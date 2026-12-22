//! Looks up the relays' names with the operating system, as other apps do. iroh's own resolver
//! reads the system's settings itself, which it cannot on Android, and then asks public servers.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::pin::Pin;

use iroh::dns::{BoxIter, DnsError, DnsResolver, Resolver, TxtRecordData};

type Answer<T> = Pin<Box<dyn Future<Output = Result<BoxIter<T>, DnsError>> + Send>>;

pub(crate) fn system() -> DnsResolver {
    DnsResolver::custom(System)
}

#[derive(Debug, Clone, Copy)]
struct System;

fn none() -> DnsError {
    n0_error::e!(DnsError::NoResponse)
}

async fn lookup(host: String) -> Result<Vec<IpAddr>, DnsError> {
    let found = tokio::net::lookup_host((host.as_str(), 0)).await.map_err(|_| none())?;
    Ok(found.map(|a| a.ip()).collect())
}

impl Resolver for System {
    fn lookup_ipv4(&self, host: String) -> Answer<Ipv4Addr> {
        Box::pin(async move {
            let v4 = |ip| if let IpAddr::V4(a) = ip { Some(a) } else { None };
            Ok(Box::new(lookup(host).await?.into_iter().filter_map(v4)) as BoxIter<Ipv4Addr>)
        })
    }

    fn lookup_ipv6(&self, host: String) -> Answer<Ipv6Addr> {
        Box::pin(async move {
            let v6 = |ip| if let IpAddr::V6(a) = ip { Some(a) } else { None };
            Ok(Box::new(lookup(host).await?.into_iter().filter_map(v6)) as BoxIter<Ipv6Addr>)
        })
    }

    /// Only iroh's address lookup services need these, and none is in use.
    fn lookup_txt(&self, _: String) -> Answer<TxtRecordData> {
        Box::pin(async { Err(none()) })
    }

    fn clear_cache(&self) {}

    fn reset(&self) -> Box<dyn Resolver> {
        Box::new(Self)
    }
}
