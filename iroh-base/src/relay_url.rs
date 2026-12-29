use std::{fmt, ops::Deref, str::FromStr, sync::Arc};

use n0_error::stack_error;
use serde::{Deserialize, Serialize};
use url::Url;

/// A URL identifying a relay server.
///
/// It is cheaply clonable, as the underlying type is wrapped into an `Arc`.  The main type
/// under the hood though is [`Url`].
///
/// To create a [`RelayUrl`] use the `From<Url>` implementation.  It adds a trailing `/` to
/// a path that lacks one, so the relay's own paths are joined under it: `https://example.com/prefix`
/// becomes `https://example.com/prefix/`.  Deserialising goes through it too.
///
/// It is encouraged to use a fully-qualified DNS domain name in the URL.  Meaning a DNS
/// name which ends in a `.`, e.g, in `relay.example.com.`.  Otherwise the DNS resolution of
/// your local host or network could interpret the DNS name as relative and in some
/// configurations might cause additional delays or even connection problems.
#[derive(
    Clone, derive_more::Display, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize,
)]
#[serde(from = "Url")]
pub struct RelayUrl(Arc<Url>);

impl From<Url> for RelayUrl {
    fn from(mut url: Url) -> Self {
        if !url.cannot_be_a_base() && !url.path().ends_with('/') {
            let path = format!("{}/", url.path());
            url.set_path(&path);
            tracing::info!(%url, "Added a trailing slash to the relay URL's path");
        }
        Self(Arc::new(url))
    }
}

impl RelayUrl {
    /// Returns the canonical form of this URL used in relay handshake signatures.
    ///
    /// Equivalent spellings map to the same string: `ws`/`wss` become `http`/`https`, default
    /// ports, userinfo, query, and fragment are dropped, a single trailing dot is stripped
    /// from domains, and the path ends with `/`. Returns `None` for unsupported schemes or
    /// missing/invalid hosts.
    ///
    /// Use this only for signing and comparing relay URLs, not for dialing: stripping a
    /// trailing dot changes DNS resolution.
    pub fn signature_canonical(&self) -> Option<String> {
        let (scheme, default_port) = match self.scheme() {
            "http" | "ws" => ("http", 80),
            "https" | "wss" => ("https", 443),
            _ => return None,
        };
        let host = match self.host()? {
            url::Host::Domain(domain) => {
                let domain = domain.strip_suffix('.').unwrap_or(domain);
                if domain.is_empty() || domain.ends_with('.') {
                    return None;
                }
                domain.to_owned()
            }
            url::Host::Ipv4(addr) => addr.to_string(),
            url::Host::Ipv6(addr) => format!("[{addr}]"),
        };
        let port = match self.port_or_known_default() {
            Some(port) if port != default_port => format!(":{port}"),
            _ => String::new(),
        };
        let path = self.path();
        let slash = if path.ends_with('/') { "" } else { "/" };
        Some(format!("{scheme}://{host}{port}{path}{slash}"))
    }
}

/// Can occur when parsing a string into a [`RelayUrl`].
#[stack_error(derive, add_meta)]
#[error("Failed to parse relay URL")]
pub struct RelayUrlParseError(#[error(std_err)] url::ParseError);

/// Support for parsing strings directly.
///
/// If you need more control over the error first create a [`Url`] and use [`RelayUrl::from`]
/// instead.
impl FromStr for RelayUrl {
    type Err = RelayUrlParseError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        let inner = Url::from_str(s).map_err(RelayUrlParseError::new)?;
        Ok(RelayUrl::from(inner))
    }
}

impl From<RelayUrl> for Url {
    fn from(value: RelayUrl) -> Self {
        Arc::unwrap_or_clone(value.0)
    }
}

/// Dereferences to the wrapped [`Url`].
///
/// Note that [`DerefMut`] is not implemented on purpose, so this type has more flexibility
/// to change the inner later.
///
/// [`DerefMut`]: std::ops::DerefMut
impl Deref for RelayUrl {
    type Target = Url;

    fn deref(&self) -> &Self::Target {
        &self.0
    }
}

impl fmt::Debug for RelayUrl {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_tuple("RelayUrl")
            .field(&DbgStr(self.0.as_str()))
            .finish()
    }
}

/// Helper struct to format a &str without allocating a String.
///
/// Maybe this is entirely unneeded and the compiler would be smart enough to never allocate
/// the String anyway.  Who knows.  Writing this was faster than checking the assembler
/// output.
struct DbgStr<'a>(&'a str);

impl fmt::Debug for DbgStr<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, r#""{}""#, self.0)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_relay_url_debug_display() {
        let url = RelayUrl::from(Url::parse("https://example.com").unwrap());

        assert_eq!(format!("{url:?}"), r#"RelayUrl("https://example.com/")"#);

        assert_eq!(format!("{url}"), "https://example.com/");
    }

    #[test]
    fn test_relay_url_absolute() {
        let url = RelayUrl::from(Url::parse("https://example.com").unwrap());

        assert_eq!(url.domain(), Some("example.com"));

        let url1 = RelayUrl::from(Url::parse("https://example.com.").unwrap());
        assert_eq!(url1.domain(), Some("example.com."));

        let url2 = RelayUrl::from(Url::parse("https://example.com./").unwrap());
        assert_eq!(url2.domain(), Some("example.com."));

        let url3 = RelayUrl::from(Url::parse("https://example.com/").unwrap());
        assert_eq!(url3.domain(), Some("example.com"));
    }

    #[test]
    fn test_relay_url_path_trailing_slash() {
        let url = RelayUrl::from(Url::parse("https://example.com/prefix").unwrap());
        assert_eq!(url.as_str(), "https://example.com/prefix/");

        let url: RelayUrl = "https://example.com/a/b?x=1".parse().unwrap();
        assert_eq!(url.as_str(), "https://example.com/a/b/?x=1");

        let url = RelayUrl::from(Url::parse("https://example.com/prefix/").unwrap());
        assert_eq!(url.as_str(), "https://example.com/prefix/");

        let url = RelayUrl::from(Url::parse("https://example.com").unwrap());
        assert_eq!(url.as_str(), "https://example.com/");
    }

    #[test]
    fn test_relay_url_deserialize_trailing_slash() {
        let url: RelayUrl = serde_json::from_str(r#""https://example.com/prefix""#).unwrap();
        assert_eq!(url.as_str(), "https://example.com/prefix/");

        let url = RelayUrl::from(Url::parse("https://example.com/prefix/").unwrap());
        let bytes = postcard::to_stdvec(&url).unwrap();
        let back: RelayUrl = postcard::from_bytes(&bytes).unwrap();
        assert_eq!(back, url);
    }

    #[test]
    fn test_relay_url_signature_canonical() {
        for (input, expected) in [
            ("https://relay.example.com", "https://relay.example.com/"),
            (
                "wss://Relay.Example.COM.:443/",
                "https://relay.example.com/",
            ),
            ("ws://relay.example.com:80", "http://relay.example.com/"),
            (
                "https://user:pw@relay.example.com/a?q=1#f",
                "https://relay.example.com/a/",
            ),
            (
                "https://relay.example.com:8443/a/",
                "https://relay.example.com:8443/a/",
            ),
            ("https://Bücher.example/", "https://xn--bcher-kva.example/"),
            ("http://[0:0::1]:3340/", "http://[::1]:3340/"),
        ] {
            let url: RelayUrl = input.parse().unwrap();
            assert_eq!(
                url.signature_canonical().as_deref(),
                Some(expected),
                "{input}"
            );
        }
        for invalid in [
            "https://./",
            "https://relay.example.com../",
            "foo://relay.example.com/",
        ] {
            let url: RelayUrl = invalid.parse().unwrap();
            assert_eq!(url.signature_canonical(), None, "{invalid}");
        }
    }
}
