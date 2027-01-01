use anyhow::{Context, ensure};
use xml::reader::{EventReader, ParserConfig, XmlEvent};
use xmltree::{Element, XMLNode};

/// The longest answer that is read.
const MAX_BYTES: usize = 4 * 1024 * 1024;
/// How deep elements can be in each other. A portal configuration has about 10
/// levels. Whatever goes through the elements, and their drop, goes one call
/// deeper for each.
const MAX_DEPTH: usize = 128;
const MAX_ATTRIBUTES: usize = 1024;
const MAX_ATTRIBUTE_BYTES: usize = 64 * 1024;
/// Each element gets a copy of the namespaces that are open there, which takes
/// this much beside their text. All copies together take no more than `MAX_BYTES`
/// eight times.
const NAMESPACE_ENTRY: usize = 64;
const MAX_NAMESPACE_BYTES: usize = 8 * MAX_BYTES;

/// Reads an answer of a portal or gateway, or any other XML from outside. What is
/// larger or deeper than any such answer is an error.
pub(crate) fn parse(body: &str) -> anyhow::Result<Element> {
  parse_all(body)?
    .into_iter()
    .find_map(|node| match node {
      XMLNode::Element(element) => Some(element),
      _ => None,
    })
    .context("The XML has no element")
}

/// [`parse`] for every node at the top, comments too.
pub(crate) fn parse_all(body: &str) -> anyhow::Result<Vec<XMLNode>> {
  ensure!(
    body.len() <= MAX_BYTES,
    "The XML is longer than {} MiB",
    MAX_BYTES / (1024 * 1024)
  );
  // Before anything reads the DTD: that puts the text of an entity in each one that names it,
  // without a limit, so a few bytes can take any amount of memory. UTF-16, which would hide the
  // keyword, is no `str`.
  ensure!(!body.contains("<!ENTITY"), "The XML declares entities");
  check_elements(body)?;
  Ok(Element::parse_all_with_config(body.as_bytes(), config())?)
}

fn config() -> ParserConfig {
  ParserConfig::new()
    .ignore_comments(false)
    .max_attributes(MAX_ATTRIBUTES)
    .max_attribute_length(MAX_ATTRIBUTE_BYTES)
}

/// Goes through `body` without a call for each level. Where it stops being XML the
/// one who builds the elements says so.
fn check_elements(body: &str) -> anyhow::Result<()> {
  let (mut depth, mut namespace_bytes) = (0_usize, 0_usize);
  for event in EventReader::new_with_config(body.as_bytes(), config()) {
    match event {
      Ok(XmlEvent::StartElement { namespace, .. }) => {
        depth += 1;
        ensure!(
          depth <= MAX_DEPTH,
          "The XML has elements that are more than {MAX_DEPTH} levels deep"
        );
        if !namespace.is_essentially_empty() {
          let bytes = namespace
            .iter()
            .map(|(prefix, uri)| prefix.len() + uri.len() + NAMESPACE_ENTRY);
          namespace_bytes += bytes.sum::<usize>();
          ensure!(
            namespace_bytes <= MAX_NAMESPACE_BYTES,
            "The XML declares too many namespaces"
          );
        }
      }
      Ok(XmlEvent::EndElement { .. }) => depth = depth.saturating_sub(1),
      Ok(_) => {}
      Err(_) => break,
    }
  }
  Ok(())
}

pub trait ElementExt {
  /// Recursively find all descendants with the given name
  fn descendants(&self, name: &str) -> Vec<&Element>;

  /// Recursively find the first descendant with the given name
  fn descendant(&self, name: &str) -> Option<&Element>;

  /// Recursively find the text of the first descendant with the given name
  fn descendant_text(&self, name: &str) -> Option<String>;

  /// Find the first child with the given name
  fn child(&self, name: &str) -> Option<&Element>;

  /// Find the text of the first child with the given name
  fn child_text(&self, name: &str) -> Option<String>;

  /// Get the direct child element with the given name
  fn children(&self, name: &str) -> Vec<&Element>;

  /// Get the attribute value by name
  fn attr(&self, name: &str) -> Option<&str>;
}

impl ElementExt for Element {
  fn descendants(&self, name: &str) -> Vec<&Element> {
    let mut results = Vec::new();

    if self.name == name {
      results.push(self);
    }

    for child in &self.children {
      if let Some(element) = child.as_element() {
        results.extend(element.descendants(name));
      }
    }

    results
  }

  fn descendant(&self, name: &str) -> Option<&Element> {
    if self.name == name {
      return Some(self);
    }

    for child in &self.children {
      if let Some(element) = child.as_element()
        && let Some(found) = element.descendant(name)
      {
        return Some(found);
      }
    }

    None
  }

  fn descendant_text(&self, name: &str) -> Option<String> {
    self
      .descendant(name)
      .and_then(|element| element.get_text().map(|s| s.to_string()))
  }

  fn child(&self, name: &str) -> Option<&Element> {
    self.get_child(name)
  }

  fn child_text(&self, name: &str) -> Option<String> {
    self
      .get_child(name)
      .and_then(|element| element.get_text().map(|s| s.to_string()))
  }

  fn children(&self, name: &str) -> Vec<&Element> {
    self
      .children
      .iter()
      .filter_map(|child| child.as_element())
      .filter(|element| element.name == name)
      .collect()
  }

  fn attr(&self, name: &str) -> Option<&str> {
    self.attributes.get(name).map(|s| s.as_str())
  }
}

#[cfg(test)]
mod tests {
  use super::*;
  use crate::{
    credential::{Credential, PasswordCredential},
    error::ProtocolError,
    gateway::{
      gateway_login,
      hip::hip_report,
      session::{SessionContext, SessionExtensionAuth, extend_session},
    },
    gp_params::GpParams,
    portal::{prelogin, retrieve_config},
    session::SessionRequestArgs,
    test_support::{http_response, serve_http},
    utils::redact::redact_xml,
  };

  fn nested(levels: usize) -> String {
    format!("{}x{}", "<a>".repeat(levels), "</a>".repeat(levels))
  }

  fn refused(body: &str) -> String {
    parse(body).unwrap_err().to_string()
  }

  #[test]
  fn an_answer_reads_as_before() {
    for file in [
      "gateway_login.xml",
      "portal_config.xml",
      "prelogin_saml.xml",
      "prelogin_standard.xml",
    ] {
      let body = std::fs::read_to_string(format!("tests/files/{file}")).unwrap();
      assert_eq!(
        parse(&body).unwrap(),
        Element::parse(body.as_bytes()).unwrap(),
        "{file}"
      );
    }
    let config = std::fs::read("tests/files/portal_config.xml").unwrap();
    assert!(config.len() * 100 < MAX_BYTES);
    for body in ["", "text", "<a><b></a>", "<a>", "<a/></a>"] {
      let before = Element::parse(body.as_bytes()).unwrap_err().to_string();
      assert_eq!(refused(body), before, "{body}");
    }
  }

  #[test]
  fn elements_can_be_so_deep_and_no_deeper() {
    let deepest = nested(MAX_DEPTH);
    let root = parse(&deepest).unwrap();
    assert_eq!(root.descendants("a").len(), MAX_DEPTH);
    assert!(root.descendant("b").is_none());
    assert!(redact_xml(deepest.as_bytes()).contains('x'));

    let too_deep = "The XML has elements that are more than 128 levels deep";
    for levels in [MAX_DEPTH + 1, 100_000] {
      assert_eq!(refused(&nested(levels)), too_deep);
      assert_eq!(refused(&"<a>".repeat(levels)), too_deep);
      assert!(redact_xml(nested(levels).as_bytes()).starts_with("[XML omitted: "));
    }
    let beside = format!("<a>{}</a>", "<b><c/></b>".repeat(10_000));
    assert_eq!(parse(&beside).unwrap().children.len(), 10_000);
  }

  #[test]
  fn a_short_answer_takes_no_endless_memory() {
    let long = format!("<a>{}</a>", "x".repeat(MAX_BYTES));
    assert_eq!(refused(&long), "The XML is longer than 4 MiB");

    let declarations: String = (0..1000).map(|n| format!(" xmlns:n{n}='u'")).collect();
    let copied = format!("<a{declarations}>{}</a>", "<b/>".repeat(100_000));
    assert_eq!(refused(&copied), "The XML declares too many namespaces");
    let copied = format!("<a xmlns='{}'>{}</a>", "u".repeat(60_000), "<b/>".repeat(100_000));
    assert_eq!(refused(&copied), "The XML declares too many namespaces");
    parse(r#"<a xmlns="urn:example" xmlns:b="urn:b"><b:c/></a>"#).unwrap();

    let attributes: String = (0..=MAX_ATTRIBUTES).map(|n| format!(" a{n}=''")).collect();
    parse(&format!("<a{attributes}/>")).unwrap_err();
    parse(&format!("<a b='{}'/>", "x".repeat(MAX_ATTRIBUTE_BYTES + 2))).unwrap_err();

    let entities = format!("<!DOCTYPE a [<!ENTITY e 'text'>]><a>{}</a>", "&e;".repeat(10));
    assert_eq!(refused(&entities), "The XML declares entities");
    parse("<!DOCTYPE a><a/>").unwrap();

    // This DTD has no end, which would be the error if anything read it.
    let each = |n: usize| format!("<!ENTITY % e{n} '{}'>", format!("%e{};", n - 1).repeat(10));
    let nested: String = (1..4).map(each).collect();
    let nested = format!("<!DOCTYPE a [<!ENTITY % e0 '0123456789'>{nested}");
    assert_eq!(refused(&nested), "The XML declares entities");
  }

  /// The program would end here, and not only the test.
  #[tokio::test]
  async fn no_answer_of_a_portal_or_gateway_ends_the_program() {
    let mut servers = Vec::new();
    let mut serve = |before: &[&str]| {
      let bodies = before.iter().map(|body| (*body).to_owned()).chain([nested(100_000)]);
      let (address, requests) = serve_http(bodies.map(|body| http_response("200 OK", &body)).collect());
      servers.push(requests);
      address
    };
    let gp_params = GpParams::builder().build();
    let credential = Credential::Password(PasswordCredential::new("alice", "secret"));
    let cookie = "authcookie=AUTH&portal=vpn.example.com&user=alice";
    let login = std::fs::read_to_string("tests/files/gateway_login.xml").unwrap();

    let session = SessionContext::new(
      serve(&[&login]),
      "portal.example.com".to_owned(),
      SessionRequestArgs::new(cookie.to_owned()),
    )
    .with_extension_auth(SessionExtensionAuth::new(credential.clone(), gp_params.clone()));
    for error in [
      prelogin(&serve(&[]), &gp_params).await.err(),
      retrieve_config(&serve(&[]), &credential, &gp_params).await.err(),
      extend_session(&session).await.err(),
      hip_report(&serve(&[]), cookie, "/nonexistent", &gp_params).await.err(),
    ] {
      let error = error.expect("an answer that cannot be read").to_string();
      assert!(error.contains("more than 128 levels deep"), "{error}");
    }
    let login = gateway_login(&serve(&[]), &credential, &gp_params, None).await.err();
    assert_eq!(login.unwrap().downcast_ref(), Some(&ProtocolError::InvalidGatewayLogin));
    // The client goes on without a report.
    let address = "<response><ip-address>192.0.2.10</ip-address></response>";
    hip_report(&serve(&[address]), cookie, "/nonexistent", &gp_params)
      .await
      .unwrap();
  }
}
