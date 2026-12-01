//! Clipboard expiry policy. The platform adapter must be supplied by the
//! desktop integration; no generic clipboard capability is exposed to JS.

use std::time::{Duration, Instant};
use zeroize::Zeroizing;

pub const DEFAULT_TTL: Duration = Duration::from_secs(30);

pub trait Clipboard {
    fn write(&mut self, value: &str) -> Result<(), &'static str>;
    fn read(&mut self) -> Result<Zeroizing<String>, &'static str>;
}

struct Lease {
    value: Zeroizing<String>,
    deadline: Instant,
}

pub struct Policy {
    enabled: bool,
    lease: Option<Lease>,
}

impl Default for Policy {
    fn default() -> Self {
        Self {
            enabled: true,
            lease: None,
        }
    }
}

impl Policy {
    pub fn copy(
        &mut self,
        clipboard: &mut impl Clipboard,
        value: Zeroizing<String>,
        now: Instant,
    ) -> Result<(), &'static str> {
        if !self.enabled {
            return Err("clipboard_disabled");
        }
        if value.is_empty() || value.len() > 65536 {
            return Err("invalid_input");
        }
        clipboard.write(&value)?;
        self.lease = Some(Lease {
            value,
            deadline: now + DEFAULT_TTL,
        });
        Ok(())
    }

    pub fn clear(&mut self, clipboard: &mut impl Clipboard) -> Result<(), &'static str> {
        if let Some(lease) = &self.lease {
            // Do not erase a subsequently copied, unrelated value.
            if clipboard.read()?.as_str() == lease.value.as_str() {
                clipboard.write("")?;
            }
            self.lease = None;
        }
        Ok(())
    }

    pub fn expire(
        &mut self,
        clipboard: &mut impl Clipboard,
        now: Instant,
    ) -> Result<(), &'static str> {
        if self
            .lease
            .as_ref()
            .is_some_and(|lease| now >= lease.deadline)
        {
            self.clear(clipboard)?;
        }
        Ok(())
    }

    pub fn set_enabled(
        &mut self,
        clipboard: &mut impl Clipboard,
        enabled: bool,
    ) -> Result<(), &'static str> {
        self.enabled = enabled;
        if !enabled {
            self.clear(clipboard)?;
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[derive(Default)]
    struct Fake {
        text: String,
        fail: bool,
    }

    impl Clipboard for Fake {
        fn write(&mut self, value: &str) -> Result<(), &'static str> {
            if self.fail {
                return Err("clipboard_unavailable");
            }
            self.text = value.to_owned();
            Ok(())
        }

        fn read(&mut self) -> Result<Zeroizing<String>, &'static str> {
            Ok(Zeroizing::new(self.text.clone()))
        }
    }

    #[test]
    fn expires_at_thirty_seconds_and_retries_failure() {
        let mut policy = Policy::default();
        let mut clipboard = Fake::default();
        let now = Instant::now();
        policy
            .copy(&mut clipboard, Zeroizing::new("synthetic".into()), now)
            .unwrap();
        policy
            .expire(&mut clipboard, now + Duration::from_secs(29))
            .unwrap();
        assert_eq!(clipboard.text, "synthetic");
        clipboard.fail = true;
        assert!(policy.expire(&mut clipboard, now + DEFAULT_TTL).is_err());
        clipboard.fail = false;
        policy.expire(&mut clipboard, now + DEFAULT_TTL).unwrap();
        assert!(clipboard.text.is_empty());
    }

    #[test]
    fn respects_new_copy_and_disable() {
        let mut policy = Policy::default();
        let mut clipboard = Fake::default();
        let now = Instant::now();
        policy
            .copy(&mut clipboard, Zeroizing::new("synthetic".into()), now)
            .unwrap();
        clipboard.text = "unrelated".into();
        policy.expire(&mut clipboard, now + DEFAULT_TTL).unwrap();
        assert_eq!(clipboard.text, "unrelated");
        policy
            .copy(&mut clipboard, Zeroizing::new("synthetic".into()), now)
            .unwrap();
        policy.set_enabled(&mut clipboard, false).unwrap();
        assert!(clipboard.text.is_empty());
        assert_eq!(
            policy.copy(&mut clipboard, Zeroizing::new("synthetic".into()), now),
            Err("clipboard_disabled")
        );
    }
}
