//! Memory-owned secrets for vault consumers.
//!
//! Values have no implicit formatting, cloning or serialization. Expose a
//! borrowed value only at the boundary that needs it; drop its owner on lock.
//! This is not a defense against a compromised process or copies made outside
//! the wrapper.

use secrecy::{ExposeSecret, SecretBox};
use zeroize::Zeroize;

/// An owned secret that is zeroized when its owner is dropped.
///
/// ```
/// use vault_security::secrets::SecretBytes;
///
/// let secret = SecretBytes::new(vec![1, 2, 3]);
/// assert!(secret.expose_secret().as_slice() == [1, 2, 3]);
/// ```
///
/// Accidental debug formatting is rejected:
///
/// ```compile_fail,E0277
/// use vault_security::secrets::SecretBytes;
///
/// let secret = SecretBytes::new(vec![1, 2, 3]);
/// let _ = format!("{secret:?}");
/// ```
///
/// Display formatting is also rejected:
///
/// ```compile_fail,E0277
/// use vault_security::secrets::SecretString;
///
/// let secret = SecretString::new(String::from("synthetic"));
/// let _ = format!("{secret}");
/// ```
pub struct Secret<T: Zeroize> {
    inner: SecretBox<T>,
}

impl<T: Zeroize> Secret<T> {
    /// Transfer ownership of a value. Prefer heap-backed buffers; moving a
    /// value cannot erase copies left outside this wrapper.
    pub fn new(value: T) -> Self {
        Self {
            inner: SecretBox::new(Box::new(value)),
        }
    }

    /// Explicit, read-only access. Do not log, persist or duplicate the result.
    pub fn expose_secret(&self) -> &T {
        self.inner.expose_secret()
    }
}

/// Owned binary secret, including keys and pairing tokens.
pub type SecretBytes = Secret<Vec<u8>>;

/// Owned UTF-8 secret, including passwords and protected fields.
pub type SecretString = Secret<String>;

#[cfg(test)]
mod tests {
    use super::*;
    use std::cell::Cell;

    struct Probe<'a> {
        bytes: [u8; 4],
        erased_before_drop: &'a Cell<bool>,
    }

    impl Zeroize for Probe<'_> {
        fn zeroize(&mut self) {
            self.bytes.zeroize();
        }
    }

    impl Drop for Probe<'_> {
        fn drop(&mut self) {
            self.erased_before_drop.set(self.bytes == [0; 4]);
        }
    }

    #[test]
    fn zeroizes_before_inner_value_is_destroyed() {
        let erased = Cell::new(false);
        let secret = Secret::new(Probe {
            bytes: [1, 2, 3, 4],
            erased_before_drop: &erased,
        });
        assert!(secret.expose_secret().bytes == [1, 2, 3, 4]);
        assert!(!erased.get());

        drop(secret);

        assert!(erased.get());
    }

    #[test]
    fn explicit_borrow_preserves_bytes_and_text() {
        let bytes = SecretBytes::new(vec![0, 1, 255]);
        let text = SecretString::new(String::from("synthetic"));
        assert!(bytes.expose_secret().as_slice() == [0, 1, 255]);
        assert!(text.expose_secret().as_str() == "synthetic");
    }
}

#[cfg(test)]
mod lint_tests;
