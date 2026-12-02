//! Native text clipboard and expiry policy; no generic WebView capability.

use std::time::{Duration, Instant};
use zeroize::Zeroizing;

pub const DEFAULT_TTL: Duration = Duration::from_secs(30);

pub trait Clipboard {
    fn write(&mut self, value: &str) -> Result<(), &'static str>;
    fn read(&mut self) -> Result<Zeroizing<String>, &'static str>;
    fn clear(&mut self) -> Result<(), &'static str> {
        self.write("")
    }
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
                clipboard.clear()?;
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

#[derive(Default)]
pub struct Native;

#[cfg(target_os = "linux")]
impl Native {
    fn handle() -> Result<gtk::Clipboard, &'static str> {
        if !gtk::is_initialized_main_thread() || gtk::gdk::Display::default().is_none() {
            return Err("clipboard_unavailable");
        }
        Ok(gtk::Clipboard::get(&gtk::gdk::SELECTION_CLIPBOARD))
    }
}

#[cfg(target_os = "linux")]
impl Clipboard for Native {
    fn write(&mut self, value: &str) -> Result<(), &'static str> {
        Self::handle()?.set_text(value);
        Ok(())
    }

    fn read(&mut self) -> Result<Zeroizing<String>, &'static str> {
        let value = Self::handle()?
            .wait_for_text()
            .map_or_else(String::new, |text| text.to_string());
        Ok(Zeroizing::new(value))
    }

    fn clear(&mut self) -> Result<(), &'static str> {
        Self::handle()?.clear();
        Ok(())
    }
}

#[cfg(target_os = "macos")]
impl Clipboard for Native {
    fn write(&mut self, value: &str) -> Result<(), &'static str> {
        use objc2_app_kit::NSPasteboard;
        use objc2_foundation::NSString;
        let board = NSPasteboard::generalPasteboard();
        let kind = NSString::from_str("public.utf8-plain-text");
        let _ = board.clearContents();
        if board.setString_forType(&NSString::from_str(value), &kind) {
            Ok(())
        } else {
            Err("clipboard_unavailable")
        }
    }

    fn read(&mut self) -> Result<Zeroizing<String>, &'static str> {
        use objc2_app_kit::NSPasteboard;
        use objc2_foundation::NSString;
        let kind = NSString::from_str("public.utf8-plain-text");
        let value = NSPasteboard::generalPasteboard()
            .stringForType(&kind)
            .map_or_else(String::new, |text| text.to_string());
        Ok(Zeroizing::new(value))
    }

    fn clear(&mut self) -> Result<(), &'static str> {
        let _ = objc2_app_kit::NSPasteboard::generalPasteboard().clearContents();
        Ok(())
    }
}

#[cfg(not(any(target_os = "linux", target_os = "macos")))]
impl Clipboard for Native {
    fn write(&mut self, _value: &str) -> Result<(), &'static str> {
        Err("clipboard_unavailable")
    }

    fn read(&mut self) -> Result<Zeroizing<String>, &'static str> {
        Err("clipboard_unavailable")
    }
}

#[derive(Default)]
pub struct NativePolicy {
    policy: Policy,
    native: Native,
}

impl NativePolicy {
    pub fn copy(&mut self, value: Zeroizing<String>) -> Result<(), &'static str> {
        self.policy.copy(&mut self.native, value, Instant::now())
    }

    pub fn set_enabled(&mut self, enabled: bool) -> Result<(), &'static str> {
        self.policy.set_enabled(&mut self.native, enabled)
    }

    pub fn tick(&mut self, active: bool) -> Result<(), &'static str> {
        if active {
            self.policy.expire(&mut self.native, Instant::now())
        } else {
            self.policy.clear(&mut self.native)
        }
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

    #[test]
    fn new_copy_gets_its_own_deadline_and_lock_clears_early() {
        let mut policy = Policy::default();
        let mut clipboard = Fake::default();
        let now = Instant::now();
        policy
            .copy(
                &mut clipboard,
                Zeroizing::new("first synthetic".into()),
                now,
            )
            .unwrap();
        policy
            .copy(
                &mut clipboard,
                Zeroizing::new("second synthetic".into()),
                now + Duration::from_secs(20),
            )
            .unwrap();
        policy.expire(&mut clipboard, now + DEFAULT_TTL).unwrap();
        assert_eq!(clipboard.text, "second synthetic");
        policy.clear(&mut clipboard).unwrap();
        assert!(clipboard.text.is_empty());
    }
}
