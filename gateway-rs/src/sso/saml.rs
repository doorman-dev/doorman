//! SAML 2.0 service provider: `GET /sso/saml/login` (HTTP-Redirect
//! AuthnRequest), `POST /sso/saml/acs` (HTTP-POST response) and
//! `GET /sso/saml/metadata`.
//!
//! Signatures are checked by samael (xmlsec) against the signing
//! certificates in the IdP metadata, and identity comes only from the
//! assertion that signature covers. Before samael sees a response, Doorman
//! refuses anything outside a narrow shape (see [`check_response_xml`]): no
//! DTD or entities, a `Response` root addressed to this ACS, exactly one
//! plain `Assertion`, same-document `#id` references only and a short
//! transform allowlist. Only SP-initiated sign-in is accepted: the response
//! must answer a stored, single-use request from this browser; assertion IDs
//! cannot be replayed; timing allows 2 minutes of clock skew.

use std::{
    str::FromStr,
    sync::{Arc, Mutex, OnceLock},
};

use axum::{
    Form,
    extract::{Query, State},
    response::{IntoResponse, Response},
};
use base64::Engine;
use http::{HeaderMap, HeaderValue, StatusCode, header};
use quick_xml::events::{BytesStart, Event};
use samael::{
    crypto::AllowedSignatureAlgorithm,
    metadata::{EntityDescriptor, HTTP_REDIRECT_BINDING},
    schema::Assertion,
    service_provider::ServiceProvider,
};
use serde::Deserialize;
use serde_json::{Value, json};

use super::{SamlMetadata, SamlSettings, config, identity::Identity, web};
use crate::{error_codes::ErrorCode, state::AppState};

const REQUEST_TTL_SECONDS: u64 = 600;
const METADATA_REFRESH_SECONDS: u64 = 3_600;
const MAX_RESPONSE_BYTES: usize = 256 * 1024;
const MAX_METADATA_BYTES: usize = 512 * 1024;
/// Assertion IDs are remembered this long (longer than any accepted validity).
const REPLAY_TTL_SECONDS: u64 = 3_600;

const ALLOWED_TRANSFORMS: &[&str] = &[
    "http://www.w3.org/2000/09/xmldsig#enveloped-signature",
    "http://www.w3.org/2001/10/xml-exc-c14n#",
    "http://www.w3.org/2001/10/xml-exc-c14n#WithComments",
    "http://www.w3.org/TR/2001/REC-xml-c14n-20010315",
    "http://www.w3.org/TR/2001/REC-xml-c14n-20010315#WithComments",
];

fn now() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|elapsed| elapsed.as_secs())
        .unwrap_or_default()
}

/// The `{public}/sso/saml/...` URLs this SP uses.
pub fn acs_url(public: &str) -> String {
    format!("{public}/sso/saml/acs")
}

fn refuse_dtd(xml: &str) -> Result<(), String> {
    let upper = xml.to_ascii_uppercase();
    if upper.contains("<!DOCTYPE") || upper.contains("<!ENTITY") {
        return Err("XML with a DTD or entity declarations is refused".to_owned());
    }
    Ok(())
}

fn attribute(element: &BytesStart<'_>, name: &str) -> Option<String> {
    element
        .attributes()
        .flatten()
        .find(|attr| attr.key.local_name().as_ref() == name.as_bytes())
        .map(|attr| String::from_utf8_lossy(&attr.value).into_owned())
}

fn is_id_reference(uri: &str) -> bool {
    let Some(id) = uri.strip_prefix('#') else {
        return false;
    };
    let mut chars = id.chars();
    chars
        .next()
        .is_some_and(|first| first.is_ascii_alphabetic() || first == '_')
        && chars.all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '-' | '.'))
}

/// The structural checks made before any signature work.
pub fn check_response_xml(xml: &str, acs_url: &str) -> Result<(), String> {
    refuse_dtd(xml)?;
    let mut reader = quick_xml::Reader::from_str(xml);
    let mut root_seen = false;
    let mut assertions = 0;
    let mut signatures = 0;
    loop {
        let event = reader
            .read_event()
            .map_err(|err| format!("malformed XML: {err}"))?;
        let element = match &event {
            Event::Eof => break,
            Event::DocType(_) => return Err("XML with a DTD is refused".to_owned()),
            Event::PI(_) => return Err("XML processing instructions are refused".to_owned()),
            Event::Start(element) | Event::Empty(element) => element,
            _ => continue,
        };
        let name = element.local_name();
        let name = name.as_ref();
        if !root_seen {
            root_seen = true;
            if name != b"Response" {
                return Err("the document root is not a SAML Response".to_owned());
            }
            if attribute(element, "Destination").as_deref() != Some(acs_url) {
                return Err("Response Destination is not this ACS".to_owned());
            }
            continue;
        }
        match name {
            b"Assertion" => assertions += 1,
            b"EncryptedAssertion" => {
                return Err("encrypted assertions are not supported".to_owned());
            }
            b"Signature" => signatures += 1,
            b"Object" | b"Manifest" => {
                return Err("signature Object and Manifest elements are refused".to_owned());
            }
            b"Reference" => {
                let uri = attribute(element, "URI").unwrap_or_default();
                if !is_id_reference(&uri) {
                    return Err(format!("signature reference {uri:?} is not a local #id"));
                }
            }
            b"Transform" => {
                let algorithm = attribute(element, "Algorithm").unwrap_or_default();
                if !ALLOWED_TRANSFORMS.contains(&algorithm.as_str()) {
                    return Err(format!("signature transform {algorithm:?} is not allowed"));
                }
            }
            _ => {}
        }
    }
    if !root_seen {
        return Err("empty document".to_owned());
    }
    if assertions != 1 {
        return Err(format!("expected one Assertion, found {assertions}"));
    }
    if signatures == 0 || signatures > 2 {
        return Err(format!(
            "expected one or two signatures, found {signatures}"
        ));
    }
    Ok(())
}

/// The IdP metadata and the SP built from it.
pub struct Provider {
    pub sp: ServiceProvider,
    pub sso_url: String,
    pub idp_entity_id: String,
}

/// Build the SP from IdP metadata; refuses metadata without signing
/// certificates (samael would otherwise accept unsigned responses).
pub fn provider_from_metadata(
    xml: &str,
    settings: &SamlSettings,
    public: &str,
) -> Result<Provider, String> {
    if xml.len() > MAX_METADATA_BYTES {
        return Err("IdP metadata is too large".to_owned());
    }
    refuse_dtd(xml)?;
    let metadata = EntityDescriptor::from_str(xml)
        .map_err(|err| format!("IdP metadata could not be parsed: {err}"))?;
    let idp_entity_id = metadata
        .entity_id
        .clone()
        .filter(|id| !id.is_empty())
        .ok_or("IdP metadata has no entityID")?;
    let sp = ServiceProvider {
        entity_id: Some(settings.sp_entity_id.clone()),
        metadata_url: Some(format!("{public}/sso/saml/metadata")),
        acs_url: Some(acs_url(public)),
        slo_url: None,
        idp_metadata: metadata,
        allow_idp_initiated: false,
        max_issue_delay: chrono::Duration::minutes(5),
        max_clock_skew: chrono::Duration::minutes(2),
        allowed_signature_algorithms: Some(vec![
            AllowedSignatureAlgorithm::RsaSha256,
            AllowedSignatureAlgorithm::RsaSha384,
            AllowedSignatureAlgorithm::RsaSha512,
            AllowedSignatureAlgorithm::EcdsaSha256,
            AllowedSignatureAlgorithm::EcdsaSha384,
            AllowedSignatureAlgorithm::EcdsaSha512,
        ]),
        ..ServiceProvider::default()
    };
    match sp.idp_signing_certs() {
        Ok(Some(certs)) if !certs.is_empty() => {}
        Ok(_) => return Err("IdP metadata has no signing certificate".to_owned()),
        Err(err) => return Err(format!("IdP signing certificate is unusable: {err}")),
    }
    let sso_url = sp
        .sso_binding_location(HTTP_REDIRECT_BINDING)
        .ok_or("IdP metadata has no HTTP-Redirect SingleSignOnService")?;
    Ok(Provider {
        sp,
        sso_url,
        idp_entity_id,
    })
}

struct Cached {
    provider: Arc<Provider>,
    loaded_at: u64,
}

fn cache() -> &'static Mutex<Option<Cached>> {
    static CACHE: OnceLock<Mutex<Option<Cached>>> = OnceLock::new();
    CACHE.get_or_init(Default::default)
}

/// The current provider: a metadata file is read once; a metadata URL is
/// refetched hourly, keeping the last good copy if a refresh fails.
async fn provider(settings: &SamlSettings, public: &str) -> Result<Arc<Provider>, String> {
    {
        let cached = cache().lock().unwrap();
        if let Some(cached) = cached.as_ref()
            && (matches!(settings.metadata, SamlMetadata::File(_))
                || now().saturating_sub(cached.loaded_at) < METADATA_REFRESH_SECONDS)
        {
            return Ok(cached.provider.clone());
        }
    }
    let loaded = match &settings.metadata {
        SamlMetadata::File(path) => {
            std::fs::read_to_string(path).map_err(|err| format!("IdP metadata file {path}: {err}"))
        }
        SamlMetadata::Url(url) => super::oidc::fetch_text(url).await,
    }
    .and_then(|xml| provider_from_metadata(&xml, settings, public));
    let mut cached = cache().lock().unwrap();
    match loaded {
        Ok(provider) => {
            let provider = Arc::new(provider);
            *cached = Some(Cached {
                provider: provider.clone(),
                loaded_at: now(),
            });
            Ok(provider)
        }
        Err(err) => match cached.as_mut() {
            Some(previous) => {
                tracing::warn!(target: "doorman::sso", "SAML metadata refresh failed, keeping the last copy: {err}");
                previous.loaded_at = now();
                Ok(previous.provider.clone())
            }
            None => Err(err),
        },
    }
}

fn values<'a>(assertion: &'a Assertion, name: &str) -> Vec<&'a str> {
    assertion
        .attribute_statements
        .iter()
        .flatten()
        .flat_map(|statement| &statement.attributes)
        .filter(|attr| {
            attr.name.as_deref() == Some(name) || attr.friendly_name.as_deref() == Some(name)
        })
        .flat_map(|attr| &attr.values)
        .filter_map(|value| value.value.as_deref())
        .collect()
}

/// The identity from a verified assertion. Requires an audience restriction
/// naming this SP (samael only checks one that is present).
pub fn identity_from(
    assertion: &Assertion,
    settings: &SamlSettings,
    idp_entity_id: &str,
) -> Result<Identity, String> {
    let audience_ok = assertion
        .conditions
        .as_ref()
        .and_then(|conditions| conditions.audience_restrictions.as_ref())
        .is_some_and(|restrictions| {
            restrictions.iter().any(|restriction| {
                restriction
                    .audience
                    .iter()
                    .any(|aud| aud == &settings.sp_entity_id)
            })
        });
    if !audience_ok {
        return Err("assertion has no audience restriction for this SP".to_owned());
    }
    let subject = assertion
        .subject
        .as_ref()
        .and_then(|subject| subject.name_id.as_ref())
        .map(|name_id| name_id.value.trim().to_owned())
        .filter(|value| !value.is_empty())
        .ok_or("assertion has no NameID")?;
    let (email, email_trusted) = match &settings.email_attribute {
        Some(name) => (
            values(assertion, name).first().map(|v| (*v).to_owned()),
            true,
        ),
        None => (subject.contains('@').then(|| subject.clone()), false),
    };
    Ok(Identity {
        provider: "saml",
        issuer: idp_entity_id.to_owned(),
        subject,
        email,
        email_trusted,
        preferred_username: None,
        groups: values(assertion, &settings.groups_attribute)
            .into_iter()
            .map(str::to_owned)
            .collect(),
    })
}

#[derive(Deserialize)]
pub struct LoginQuery {
    return_to: Option<String>,
}

/// `GET /sso/saml/login?return_to=`: redirect to the IdP with an AuthnRequest.
pub async fn saml_login(
    State(state): State<AppState>,
    Query(query): Query<LoginQuery>,
) -> Response {
    let config = config();
    let (Some(settings), Some(public)) = (&config.saml, &config.public_url) else {
        return web::fail(ErrorCode::SSO_NOT_CONFIGURED);
    };
    let Some(storage) = state.storage.as_deref() else {
        return web::reject("no state store");
    };
    let provider = match provider(settings, public).await {
        Ok(provider) => provider,
        Err(err) => return web::reject(err),
    };
    let mut request = match provider.sp.make_authentication_request(&provider.sso_url) {
        Ok(request) => request,
        Err(err) => return web::reject(err),
    };
    request.id = format!("_{}", web::random());
    let saved = json!({"return_to": web::safe_return_to(query.return_to.as_deref())});
    if let Err(err) = storage
        .set_ephemeral(
            &format!("sso_saml_request:{}", request.id),
            saved,
            REQUEST_TTL_SECONDS,
        )
        .await
    {
        return web::reject(err);
    }
    match request.redirect(&request.id) {
        Ok(Some(url)) => web::redirect(url.as_str(), vec![web::flow_cookie(&request.id)]),
        Ok(None) => web::reject("AuthnRequest has no destination"),
        Err(err) => web::reject(err),
    }
}

#[derive(Deserialize)]
pub struct AcsForm {
    #[serde(rename = "SAMLResponse")]
    saml_response: Option<String>,
    #[serde(rename = "RelayState")]
    relay_state: Option<String>,
}

/// `POST /sso/saml/acs`: check the response and sign in.
pub async fn saml_acs(
    State(state): State<AppState>,
    headers: HeaderMap,
    Form(form): Form<AcsForm>,
) -> Response {
    let config = config();
    let (Some(settings), Some(public)) = (&config.saml, &config.public_url) else {
        return web::fail(ErrorCode::SSO_NOT_CONFIGURED);
    };
    let Some(storage) = state.storage.as_deref() else {
        return web::reject("no state store");
    };
    // The RelayState is the request ID; it must be pending and started by
    // this browser (IdP-initiated sign-in is refused).
    let Some(request_id) = form.relay_state.as_deref().filter(|id| !id.is_empty()) else {
        return web::reject("SAML response without RelayState (IdP-initiated sign-in is refused)");
    };
    if !web::flow_cookie_matches(&headers, request_id) {
        return web::reject("SAML flow was not started by this browser");
    }
    let key = format!("sso_saml_request:{request_id}");
    let saved = storage.get_ephemeral(&key).await.ok().flatten();
    let Some(saved) = saved.filter(|saved| !saved.is_null()) else {
        return web::reject("unknown, expired or reused SAML request");
    };
    let _ = storage.set_ephemeral(&key, Value::Null, 1).await;
    let Some(encoded) = form.saml_response else {
        return web::reject("no SAMLResponse");
    };
    if encoded.len() > MAX_RESPONSE_BYTES * 4 / 3 + 4 {
        return web::reject("SAMLResponse is too large");
    }
    let compact: String = encoded.split_whitespace().collect();
    let xml = match base64::engine::general_purpose::STANDARD
        .decode(compact)
        .ok()
        .and_then(|bytes| String::from_utf8(bytes).ok())
    {
        Some(xml) => xml,
        None => return web::reject("SAMLResponse is not base64 UTF-8"),
    };
    let provider = match provider(settings, public).await {
        Ok(provider) => provider,
        Err(err) => return web::reject(err),
    };
    if let Err(err) = check_response_xml(&xml, &acs_url(public)) {
        return web::reject(err);
    }
    let assertion = match provider.sp.parse_xml_response(&xml, Some(&[request_id])) {
        Ok(assertion) => assertion,
        Err(err) => return web::reject(format!("SAML response rejected: {err}")),
    };
    let replay_key = format!("sso_saml_assertion:{}", assertion.id);
    if storage
        .get_ephemeral(&replay_key)
        .await
        .ok()
        .flatten()
        .is_some_and(|seen| !seen.is_null())
    {
        return web::reject("SAML assertion was already used");
    }
    let _ = storage
        .set_ephemeral(&replay_key, json!(true), REPLAY_TTL_SECONDS)
        .await;
    let identity = match identity_from(&assertion, settings, &provider.idp_entity_id) {
        Ok(identity) => identity,
        Err(err) => return web::reject(err),
    };
    let return_to = web::safe_return_to(saved["return_to"].as_str());
    web::finish(&state, &headers, storage, &identity, &return_to).await
}

fn xml_escape(value: &str) -> String {
    value
        .replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
}

/// `GET /sso/saml/metadata`: this SP's metadata for the IdP admin (written
/// here: samael's builder requires a logout URL Doorman does not offer).
pub async fn saml_metadata() -> Response {
    let config = config();
    let (Some(settings), Some(public)) = (&config.saml, &config.public_url) else {
        return StatusCode::NOT_FOUND.into_response();
    };
    let xml = format!(
        r#"<?xml version="1.0" encoding="UTF-8"?>
<md:EntityDescriptor xmlns:md="urn:oasis:names:tc:SAML:2.0:metadata" entityID="{entity}">
  <md:SPSSODescriptor AuthnRequestsSigned="false" WantAssertionsSigned="true" protocolSupportEnumeration="urn:oasis:names:tc:SAML:2.0:protocol">
    <md:NameIDFormat>urn:oasis:names:tc:SAML:2.0:nameid-format:persistent</md:NameIDFormat>
    <md:AssertionConsumerService Binding="urn:oasis:names:tc:SAML:2.0:bindings:HTTP-POST" Location="{acs}" index="0" isDefault="true"/>
  </md:SPSSODescriptor>
</md:EntityDescriptor>
"#,
        entity = xml_escape(&settings.sp_entity_id),
        acs = xml_escape(&acs_url(public)),
    );
    let mut response = xml.into_response();
    response.headers_mut().insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("application/samlmetadata+xml"),
    );
    response
}

#[cfg(test)]
mod tests {
    use super::*;

    const ACS: &str = "https://doorman.example.com/sso/saml/acs";

    fn response(inner: &str) -> String {
        format!(
            r##"<samlp:Response xmlns:samlp="urn:oasis:names:tc:SAML:2.0:protocol" xmlns:ds="http://www.w3.org/2000/09/xmldsig#" Destination="{ACS}"><saml:Assertion xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion" ID="a1"><ds:Signature><ds:SignedInfo><ds:Reference URI="#a1"><ds:Transforms><ds:Transform Algorithm="http://www.w3.org/2000/09/xmldsig#enveloped-signature"/></ds:Transforms></ds:Reference></ds:SignedInfo></ds:Signature>{inner}</saml:Assertion></samlp:Response>"##
        )
    }

    #[test]
    fn response_shape_checks() {
        assert!(check_response_xml(&response(""), ACS).is_ok());
        let bad = [
            format!("<!DOCTYPE x [<!ENTITY e 'x'>]>{}", response("")),
            response("").replace(ACS, "https://evil.example.com/acs"),
            response(r#"<saml:Assertion ID="a2"/>"#),
            response(r#"<ds:Object/>"#),
            response("").replace("URI=\"#a1\"", "URI=\"https://evil.example.com/x\""),
            response("").replace("URI=\"#a1\"", "URI=\"#xpointer(/)\""),
            response("").replace("URI=\"#a1\"", "URI=\"\""),
            response("").replace(
                "xmldsig#enveloped-signature",
                "http://www.w3.org/TR/1999/REC-xslt-19991116",
            ),
            response("")
                .replace("<ds:Signature>", "<x>")
                .replace("</ds:Signature>", "</x>"),
            "<saml:Assertion xmlns:saml=\"urn:oasis:names:tc:SAML:2.0:assertion\"/>".to_owned(),
            response("<?evil x?>"),
            response("<saml:EncryptedAssertion/>"),
        ];
        for xml in bad {
            assert!(check_response_xml(&xml, ACS).is_err(), "{xml}");
        }
    }
}
