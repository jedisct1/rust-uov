use crate::{DefaultXof, PublicKey, SALT_LEN, SecretKey};
use signature3::rand_core::TryCryptoRng;
use signature3::{
    Keypair, MultipartVerifier, RandomizedMultipartSigner, RandomizedSigner, SignatureEncoding,
    Verifier,
};

/// A signature for the traits of the [`signature`](signature3) crate.
///
/// Needs the `signature3` feature.
///
/// The traits use SHAKE256, so these are regular UOV signatures, like the ones from [`SecretKey::sign`].
///
/// Errors from the traits don't say what went wrong.
///
/// Use the methods of the keys if you need to know.
///
/// ```
/// use uov_signatures::reexports::signature3::{RandomizedSigner, Verifier};
/// use uov_signatures::{Signature, UOV_IS};
///
/// let rng = &mut rand::rng();
/// let (pk, sk) = UOV_IS.keypair(rng);
/// let sig: Signature = sk.try_sign_with_rng(rng, b"hello")?;
/// Verifier::verify(&pk, b"hello", &sig)?;
/// # Ok::<(), uov_signatures::reexports::signature3::Error>(())
/// ```
///
/// `pk.verify()` calls [`PublicKey::verify`], which takes bytes, so the example uses `Verifier::verify` instead.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct Signature(Vec<u8>);

impl From<&[u8]> for Signature {
    fn from(bytes: &[u8]) -> Self {
        Self(bytes.to_vec())
    }
}

impl From<Signature> for Vec<u8> {
    fn from(sig: Signature) -> Self {
        sig.0
    }
}

impl AsRef<[u8]> for Signature {
    fn as_ref(&self) -> &[u8] {
        &self.0
    }
}

impl SignatureEncoding for Signature {
    type Repr = Vec<u8>;
}

impl Verifier<Signature> for PublicKey {
    fn verify(&self, msg: &[u8], sig: &Signature) -> Result<(), signature3::Error> {
        self.multipart_verify(&[msg], sig)
    }
}

impl MultipartVerifier<Signature> for PublicKey {
    fn multipart_verify(&self, msg: &[&[u8]], sig: &Signature) -> Result<(), signature3::Error> {
        self.verify_parts::<DefaultXof>(msg, &sig.0)
            .map_err(|_| signature3::Error::new())
    }
}

impl RandomizedSigner<Signature> for SecretKey {
    fn try_sign_with_rng<R: TryCryptoRng + ?Sized>(
        &self,
        rng: &mut R,
        msg: &[u8],
    ) -> Result<Signature, signature3::Error> {
        self.try_multipart_sign_with_rng(rng, &[msg])
    }
}

impl RandomizedMultipartSigner<Signature> for SecretKey {
    fn try_multipart_sign_with_rng<R: TryCryptoRng + ?Sized>(
        &self,
        rng: &mut R,
        msg: &[&[u8]],
    ) -> Result<Signature, signature3::Error> {
        let mut salt = [0; SALT_LEN];
        rng.try_fill_bytes(&mut salt)
            .map_err(|_| signature3::Error::new())?;
        let sig = self.sign_with_salt::<DefaultXof>(msg, &salt);
        sig.map(Signature).map_err(|_| signature3::Error::new())
    }
}

/// This rebuilds the public key from the seed every time, so call it once and keep the result.
impl Keypair for SecretKey {
    type VerifyingKey = PublicKey;

    fn verifying_key(&self) -> PublicKey {
        self.params.keypair_from_seed(self.seed()).0
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::UOV_IS;

    #[test]
    fn signature_traits() {
        let rng = &mut rand::rng();
        let (pk, sk) = UOV_IS.keypair(rng);
        assert_eq!(sk.verifying_key(), pk);

        let sig: Signature = sk.multipart_sign_with_rng(rng, &[b"hel", b"lo"]);
        assert!(Verifier::verify(&pk, b"hello", &sig).is_ok());
        assert!(pk.multipart_verify(&[b"he", b"", b"llo"], &sig).is_ok());
        assert!(Verifier::verify(&pk, b"hellO", &sig).is_err());
    }
}
