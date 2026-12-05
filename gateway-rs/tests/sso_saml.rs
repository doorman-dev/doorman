//! Console SSO through SAML (step 9, C3). The IdP is simulated with samael's
//! IdP helpers: a fresh key and certificate per run, metadata written to a
//! temporary file, and responses signed at test time (so timing checks see
//! current timestamps). Configured cases run in a child process because the
//! SSO environment is read once per process.

#[path = "common/mcp.rs"]
mod mcp_common;

use base64::Engine;
use http::{Method, StatusCode};
use mcp_common::*;
use samael::{
    crypto::{Crypto, CryptoProvider},
    idp::{
        CertificateParams, IdentityProvider, KeyType, Rsa,
        response_builder::{ResponseAttribute, build_response_template},
        sp_extractor::RequiredAttribute,
    },
    schema::Response,
    traits::ToXml,
};
use serde_json::{Value, json};

const PUBLIC: &str = "http://127.0.0.1:3001";
const CONSOLE: &str = "http://127.0.0.1:3000";
const IDP_ENTITY: &str = "https://idp.example.com/saml";
const IDP_SSO: &str = "https://idp.example.com/sso";
const REJECTED: &str = "http://127.0.0.1:3000/login?sso_error=SSO002";

struct Idp {
    idp: IdentityProvider,
    cert: samael::crypto::CertificateDer,
}

impl Idp {
    fn new() -> Self {
        let idp = IdentityProvider::generate_new(KeyType::Rsa(Rsa::Rsa2048)).unwrap();
        let cert = idp
            .create_certificate(&CertificateParams {
                common_name: "test idp",
                issuer_name: "test idp",
                days_until_expiration: 2,
            })
            .unwrap();
        Self { idp, cert }
    }

    fn metadata(&self) -> String {
        let cert = base64::engine::general_purpose::STANDARD.encode(self.cert.der_data());
        format!(
            r#"<md:EntityDescriptor xmlns:md="urn:oasis:names:tc:SAML:2.0:metadata" entityID="{IDP_ENTITY}"><md:IDPSSODescriptor protocolSupportEnumeration="urn:oasis:names:tc:SAML:2.0:protocol"><md:KeyDescriptor use="signing"><ds:KeyInfo xmlns:ds="http://www.w3.org/2000/09/xmldsig#"><ds:X509Data><ds:X509Certificate>{cert}</ds:X509Certificate></ds:X509Data></ds:KeyInfo></md:KeyDescriptor><md:SingleSignOnService Binding="urn:oasis:names:tc:SAML:2.0:bindings:HTTP-Redirect" Location="{IDP_SSO}"/></md:IDPSSODescriptor></md:EntityDescriptor>"#
        )
    }

    /// An unsigned response template for `name_id`, answering `request_id`.
    fn template(&self, name_id: &str, request_id: &str, attributes: &[(&str, &str)]) -> Response {
        let attributes: Vec<ResponseAttribute> = attributes
            .iter()
            .map(|(name, value)| ResponseAttribute {
                required_attribute: RequiredAttribute {
                    name: (*name).to_owned(),
                    format: None,
                },
                value,
            })
            .collect();
        let mut response = build_response_template(
            &self.cert,
            name_id,
            &format!("{PUBLIC}/sso/saml/metadata"),
            IDP_ENTITY,
            &format!("{PUBLIC}/sso/saml/acs"),
            request_id,
            &attributes,
        );
        // Real IdPs bound the bearer confirmation; samael requires it.
        let assertion = response.assertion.as_mut().unwrap();
        for confirmation in assertion
            .subject
            .as_mut()
            .unwrap()
            .subject_confirmations
            .as_mut()
            .unwrap()
        {
            confirmation
                .subject_confirmation_data
                .as_mut()
                .unwrap()
                .not_on_or_after = Some(chrono::Utc::now() + chrono::Duration::minutes(5));
        }
        response
    }

    /// Sign with a SHA-256 digest (samael's template uses SHA-1, which
    /// Doorman refuses; the `sha1 digest` case below checks that).
    fn sign(&self, response: &Response) -> String {
        let mut response = response.clone();
        if let Some(signature) = response.signature.as_mut() {
            signature.signed_info.reference[0].digest_method.algorithm =
                samael::signature::DigestAlgorithm::Sha256;
        }
        self.sign_as_is(&response)
    }

    fn sign_as_is(&self, response: &Response) -> String {
        Crypto::sign_xml(
            response.to_string().unwrap(),
            &self.idp.export_private_key_der().unwrap(),
        )
        .unwrap()
    }
}

fn location(response: &axum::response::Response) -> String {
    // A redirect, or the success page's `Refresh: 0;url=...`.
    let headers = response.headers();
    if let Some(to) = headers.get(http::header::LOCATION) {
        return to.to_str().unwrap_or_default().to_owned();
    }
    headers
        .get(http::header::REFRESH)
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.split_once("url="))
        .map(|(_, to)| to.to_owned())
        .unwrap_or_default()
}

fn query_of(url: &str, name: &str) -> Option<String> {
    url::Url::parse(url)
        .ok()?
        .query_pairs()
        .find(|(key, _)| key == name)
        .map(|(_, value)| value.into_owned())
}

#[tokio::test]
async fn saml_sign_in_end_to_end() {
    let metadata_path = std::env::var("SSO_TEST_SAML_METADATA").ok();
    if metadata_path.is_none() {
        let path = std::env::temp_dir().join(format!("doorman-saml-{}.xml", uuid::Uuid::new_v4()));
        let path = path.to_str().unwrap().to_owned();
        let passed = run_in_child(
            "saml_sign_in_end_to_end",
            &[
                ("SSO_TEST_SAML_METADATA", path.as_str()),
                ("DOORMAN_PUBLIC_URL", PUBLIC),
                ("DOORMAN_CONSOLE_URL", CONSOLE),
                ("SSO_SAML_IDP_METADATA_FILE", path.as_str()),
                ("SSO_SAML_EMAIL_ATTRIBUTE", "email"),
                ("SSO_GROUP_MAP", r#"{"idp-eng":["eng"]}"#),
            ],
        );
        let _ = std::fs::remove_file(&path);
        assert!(passed);
        return;
    }
    let idp = Idp::new();
    std::fs::write(metadata_path.unwrap(), idp.metadata()).unwrap();
    let setup = setup(json!({})).await;
    let app = &setup.app;

    // SP metadata for the IdP admin.
    let response = call(app, Method::GET, "/sso/saml/metadata", None, &[], None).await;
    assert_eq!(response.status(), StatusCode::OK);
    let text = String::from_utf8(bytes(response).await.to_vec()).unwrap();
    assert!(
        text.contains(&format!("{PUBLIC}/sso/saml/acs"))
            && text.contains(&format!("entityID=\"{PUBLIC}/sso/saml/metadata\"")),
        "{text}"
    );

    // Start a flow: the request ID comes back as RelayState and in the cookie.
    let start = || async {
        let response = call(
            app,
            Method::GET,
            "/sso/saml/login?return_to=%2Foauth%2Fconsent%3Frequest%3Dabc",
            None,
            &[],
            None,
        )
        .await;
        assert_eq!(response.status(), StatusCode::FOUND);
        let to = location(&response);
        assert!(to.starts_with(&format!("{IDP_SSO}?SAMLRequest=")), "{to}");
        let id = query_of(&to, "RelayState").unwrap();
        let cookie = response
            .headers()
            .get(http::header::SET_COOKIE)
            .unwrap()
            .to_str()
            .unwrap()
            .to_owned();
        assert!(
            cookie.starts_with(&format!("doorman_sso_flow={id};")),
            "{cookie}"
        );
        id
    };
    let post = |xml: String, relay: Option<String>, cookie: Option<String>| async move {
        let mut form = url::form_urlencoded::Serializer::new(String::new());
        form.append_pair(
            "SAMLResponse",
            &base64::engine::general_purpose::STANDARD.encode(xml),
        );
        if let Some(relay) = &relay {
            form.append_pair("RelayState", relay);
        }
        let cookie = cookie.or_else(|| relay.map(|id| format!("doorman_sso_flow={id}")));
        let headers: Vec<(&str, &str)> = cookie
            .as_deref()
            .map(|cookie| vec![("cookie", cookie)])
            .unwrap_or_default();
        call(
            app,
            Method::POST,
            "/sso/saml/acs",
            None,
            &headers,
            Some(("application/x-www-form-urlencoded", form.finish())),
        )
        .await
    };
    let dana = [
        ("email", "dana@example.com"),
        ("groups", "idp-eng"),
        ("groups", "other"),
    ];

    // A valid signed response: JIT user with mapped groups, session cookies,
    // back to where the flow started.
    let id = start().await;
    let signed = idp.sign(&idp.template("saml-dana", &id, &dana));
    let response = post(signed.clone(), Some(id.clone()), None).await;
    assert_eq!(response.status(), StatusCode::OK);
    assert_eq!(
        location(&response),
        format!("{CONSOLE}/oauth/consent?request=abc")
    );
    let cookies: Vec<String> = response
        .headers()
        .get_all(http::header::SET_COOKIE)
        .iter()
        .map(|v| v.to_str().unwrap().to_owned())
        .collect();
    assert!(
        cookies
            .iter()
            .any(|c| c.starts_with("access_token_cookie=")),
        "{cookies:?}"
    );
    let user = setup
        .storage
        .find_one("users", &json!({"email": "dana@example.com"}))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(user["groups"], json!(["eng"]));
    assert_eq!(user["sso"]["provider"], "saml");
    assert_eq!(user["sso_key"], format!("{IDP_ENTITY}#saml-dana"));

    // The same response again: the request is single use.
    let response = post(signed.clone(), Some(id.clone()), None).await;
    assert_eq!(location(&response), REJECTED);
    // ...and the same assertion in a new flow fails InResponseTo.
    let id2 = start().await;
    assert_eq!(location(&post(signed, Some(id2), None).await), REJECTED);

    let rejected = |name: &'static str| {
        move |response: axum::response::Response| {
            assert_eq!(location(&response), REJECTED, "{name}");
        }
    };

    // IdP-initiated (no RelayState) and another browser's flow.
    let id = start().await;
    let signed = idp.sign(&idp.template("saml-dana", &id, &dana));
    rejected("idp-initiated")(post(signed.clone(), None, None).await);
    rejected("no flow cookie")(
        post(signed, Some(id), Some("doorman_sso_flow=other".to_owned())).await,
    );

    // Unsigned, signed by another key, tampered after signing.
    let id = start().await;
    rejected("unsigned")(
        post(
            idp.template("saml-dana", &id, &dana).to_string().unwrap(),
            Some(id),
            None,
        )
        .await,
    );
    let id = start().await;
    let other = Idp::new();
    let mut forged = other.template("saml-dana", &id, &dana);
    forged.issuer.as_mut().unwrap().value = Some(IDP_ENTITY.to_owned());
    rejected("other key")(post(other.sign(&forged), Some(id), None).await);
    let id = start().await;
    let tampered = idp
        .sign(&idp.template("saml-dana", &id, &dana))
        .replace("saml-dana", "saml-admin");
    rejected("tampered")(post(tampered, Some(id), None).await);

    // SHA-1 digests are refused.
    let id = start().await;
    rejected("sha1 digest")(
        post(
            idp.sign_as_is(&idp.template("saml-dana", &id, &dana)),
            Some(id),
            None,
        )
        .await,
    );

    // Wrong audience, wrong destination, expired.
    let id = start().await;
    let mut response = idp.template("saml-dana", &id, &dana);
    let conditions = response
        .assertion
        .as_mut()
        .unwrap()
        .conditions
        .as_mut()
        .unwrap();
    conditions.audience_restrictions.as_mut().unwrap()[0].audience =
        vec!["https://other-sp.example.com".to_owned()];
    rejected("audience")(post(idp.sign(&response), Some(id), None).await);
    let id = start().await;
    let mut response = idp.template("saml-dana", &id, &dana);
    response.destination = Some("https://evil.example.com/acs".to_owned());
    rejected("destination")(post(idp.sign(&response), Some(id), None).await);
    let id = start().await;
    let mut response = idp.template("saml-dana", &id, &dana);
    let past = chrono::Utc::now() - chrono::Duration::hours(1);
    response.issue_instant = past;
    let assertion = response.assertion.as_mut().unwrap();
    assertion.issue_instant = past;
    let conditions = assertion.conditions.as_mut().unwrap();
    conditions.not_before = Some(past);
    conditions.not_on_or_after = Some(past + chrono::Duration::minutes(5));
    rejected("expired")(post(idp.sign(&response), Some(id), None).await);

    // A DTD, and signature wrapping: the signed response is kept, and an
    // extra unsigned assertion for another subject is slipped in.
    let id = start().await;
    let signed = idp.sign(&idp.template("saml-dana", &id, &dana));
    rejected("dtd")(
        post(
            format!("<!DOCTYPE r [<!ENTITY x \"y\">]>{signed}"),
            Some(id),
            None,
        )
        .await,
    );
    let id = start().await;
    let signed = idp.sign(&idp.template("saml-dana", &id, &dana));
    let evil = idp
        .template("saml-admin", &id, &[("email", "admin@doorman.dev")])
        .assertion
        .unwrap()
        .to_string()
        .unwrap();
    let close = signed.rfind("</").unwrap();
    let wrapped = format!("{}{evil}{}", &signed[..close], &signed[close..]);
    rejected("wrapping")(post(wrapped, Some(id), None).await);

    // Nothing above created or changed an account.
    let users = setup.storage.find_many("users", &json!({})).await.unwrap();
    assert_eq!(
        users
            .iter()
            .filter(|user| user.get("sso").is_some_and(|sso| !sso.is_null()))
            .count(),
        1,
        "{users:?}"
    );
    let _: Option<Value> = None;
}

#[tokio::test]
async fn saml_routes_when_off() {
    let setup = setup(json!({})).await;
    let response = call(&setup.app, Method::GET, "/sso/saml/login", None, &[], None).await;
    assert!(
        location(&response).ends_with("/login?sso_error=SSO001"),
        "{}",
        location(&response)
    );
    let response = call(
        &setup.app,
        Method::GET,
        "/sso/saml/metadata",
        None,
        &[],
        None,
    )
    .await;
    assert_eq!(response.status(), StatusCode::NOT_FOUND);
}
