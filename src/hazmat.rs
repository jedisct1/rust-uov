//! Low-level UOV operations for protocols that define their own targets.
//!
//! For ordinary signatures, use [`SecretKey::sign`] instead.

use crate::{DefaultXof, Error, SecretKey, Xof};

/// Deterministically derives a preimage of `target` under the public map.
///
/// `target` must be [`Params::target_len`](crate::Params::target_len) bytes long, and the returned
/// preimage is [`Params::preimage_len`](crate::Params::preimage_len) bytes long.
///
/// `domain` is a non-empty tag mixed into the SHAKE256 vinegar derivation to separate it from
/// [`SecretKey::sign`] and other protocols.
///
/// Returns [`Error::InvalidLength`] if `target` has the wrong length or `domain` is empty.
///
/// # Warning
///
/// Anyone who can request preimages of arbitrary targets can obtain signatures on arbitrary
/// messages.
///
/// The protocol will usually need to verify something about the message from which the target was
/// derived, e.g., via a zero-knowledge proof.
///
/// [`PublicKey::eval`](crate::PublicKey::eval) does not take `domain`, so a preimage valid in one
/// protocol is also valid in any other protocol sharing the same key.
///
/// Always use a separate key for each `domain`, and never reuse a key between this function and
/// [`SecretKey::sign`].
pub fn derive_preimage(sk: &SecretKey, target: &[u8], domain: &[u8]) -> Result<Vec<u8>, Error> {
    if target.len() != sk.params.target_len() || domain.is_empty() {
        return Err(Error::InvalidLength);
    }
    let mut h = DefaultXof::default();
    h.update(target);
    h.update(sk.seed());
    h.update(domain);
    sk.solve_preimage(target, h, &[])
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{SALT_LEN, UOV_III, UOV_IP, UOV_IS, UOV_V};

    #[test]
    fn preimages() {
        for p in [&UOV_IS, &UOV_IP, &UOV_III, &UOV_V] {
            let (pk, sk) = p.keypair_from_seed(&[42; 32]);
            let target = vec![0xab; p.target_len()];
            let w = derive_preimage(&sk, &target, b"test").unwrap();
            assert_eq!(w.len(), p.preimage_len());
            assert_eq!(w, derive_preimage(&sk, &target, b"test").unwrap());
            assert_eq!(pk.eval(&w).unwrap(), target);
            assert_eq!(pk.eval(&w[1..]), Err(Error::InvalidLength));
            assert_eq!(
                pk.eval(&vec![0; p.signature_len()]),
                Err(Error::InvalidLength)
            );
            assert_ne!(
                w,
                derive_preimage(&sk, &target, b"UOV-derive-preimage").unwrap()
            );
            assert_eq!(
                derive_preimage(&sk, &target, b""),
                Err(Error::InvalidLength)
            );
            assert_eq!(
                derive_preimage(&sk, &target[1..], b"test"),
                Err(Error::InvalidLength)
            );

            // Matching the msg || salt prefix of a signature must not reuse the vinegar vector.
            let msg = vec![0xcd; p.target_len() - SALT_LEN];
            let sig = sk.sign(&msg, &mut rand::rng()).unwrap();
            let (w_sig, salt) = sig.split_at(p.preimage_len());
            let w_pre = derive_preimage(&sk, &[&msg[..], salt].concat(), b"test").unwrap();
            let diff: Vec<u8> = w_sig.iter().zip(&w_pre).map(|(a, b)| a ^ b).collect();
            assert_ne!(pk.eval(&diff).unwrap(), vec![0; p.target_len()]);
        }
    }
}
