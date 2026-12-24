//! The name of an address.

#[cfg(not(windows))]
pub use dns_lookup::lookup_addr;
#[cfg(windows)]
pub use windows::lookup_addr;

#[cfg(windows)]
mod windows {
  use std::{
    io::{Error, Result},
    net::IpAddr,
    ptr::null_mut,
    slice,
  };

  use windows_sys::Win32::{
    Foundation::DNS_INFO_NO_RECORDS,
    NetworkManagement::Dns::{
      DNS_QUERY_NO_MULTICAST, DNS_QUERY_NO_NETBT, DNS_QUERY_TREAT_AS_FQDN, DNS_RECORDA, DNS_TYPE_PTR, DnsFree,
      DnsFreeRecordList, DnsQuery_W,
    },
  };

  /// The name that DNS or the hosts file has for `address`. `getnameinfo` would
  /// also ask the computers of the local network, which takes more than four
  /// seconds when none knows it, and any of them could answer.
  pub fn lookup_addr(address: &IpAddr) -> Result<String> {
    let name: Vec<u16> = reverse_name(address).encode_utf16().chain([0]).collect();
    let mut records = Records(null_mut());
    #[expect(unsafe_code, reason = "calls the DNS client of Windows")]
    // SAFETY: the name has a zero at its end, and the records are freed once.
    let code = unsafe {
      DnsQuery_W(
        name.as_ptr(),
        DNS_TYPE_PTR,
        DNS_QUERY_NO_NETBT | DNS_QUERY_NO_MULTICAST | DNS_QUERY_TREAT_AS_FQDN,
        null_mut(),
        &raw mut records.0,
        null_mut(),
      )
    };
    if code != 0 {
      return Err(Error::from_raw_os_error(code as i32));
    }
    records
      .name()
      .ok_or_else(|| Error::from_raw_os_error(DNS_INFO_NO_RECORDS))
  }

  fn reverse_name(address: &IpAddr) -> String {
    match address {
      IpAddr::V4(address) => {
        let [a, b, c, d] = address.octets();
        format!("{d}.{c}.{b}.{a}.in-addr.arpa")
      }
      IpAddr::V6(address) => {
        let mut name = String::new();
        for byte in address.octets().iter().rev() {
          name += &format!("{:x}.{:x}.", byte & 15, byte >> 4);
        }
        name + "ip6.arpa"
      }
    }
  }

  /// What the DNS client gave, a list that ends in null.
  struct Records(*mut DNS_RECORDA);

  impl Records {
    #[expect(unsafe_code, reason = "reads what the DNS client gave")]
    fn name(&self) -> Option<String> {
      let mut next = self.0.cast_const();
      // SAFETY: each record is whole until the list is freed. One of this type
      // has a name, in UTF-16 since the question was, with a zero at its end.
      unsafe {
        while let Some(record) = next.as_ref() {
          if record.wType == DNS_TYPE_PTR {
            let name: *const u16 = record.Data.PTR.pNameHost.cast_const().cast();
            if !name.is_null() {
              let length = (0..).take_while(|at| *name.add(*at) != 0).count();
              return Some(String::from_utf16_lossy(slice::from_raw_parts(name, length)));
            }
          }
          next = record.pNext;
        }
      }
      None
    }
  }

  impl Drop for Records {
    #[expect(unsafe_code, reason = "calls the DNS client of Windows")]
    fn drop(&mut self) {
      // SAFETY: null is allowed, and nothing else has the list.
      unsafe { DnsFree(self.0.cast_const().cast(), DnsFreeRecordList) };
    }
  }

  #[cfg(test)]
  mod tests {
    use super::*;

    #[test]
    fn an_address_has_its_name_in_the_reverse_zone() {
      for (address, name) in [
        ("192.0.2.17", "17.2.0.192.in-addr.arpa"),
        (
          "2001:db8::1:ab",
          "b.a.0.0.1.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.8.b.d.0.1.0.0.2.ip6.arpa",
        ),
      ] {
        assert_eq!(reverse_name(&address.parse().unwrap()), name);
      }
    }

    #[test]
    fn this_machine_has_a_name() {
      for address in ["127.0.0.1", "::1"] {
        assert_ne!(lookup_addr(&address.parse().unwrap()).unwrap(), "", "{address}");
      }
    }
  }
}
