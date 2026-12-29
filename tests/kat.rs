//! Reproduces the output of `PQCgenKAT_sign`, whose digests are in `pqov/SHA256SUMS`.

use aes::Aes256;
use aes::cipher::{Array, BlockCipherEncrypt, KeyInit};
use ct_codecs::{Encoder, Hex};
use rand_core::{Infallible, Rng, TryCryptoRng, TryRng, utils};
use uov_signatures::{Params, UOV_III, UOV_IP, UOV_IS, UOV_V};

/// The NIST AES-256 CTR DRBG.
struct Drbg {
    key: [u8; 32],
    v: [u8; 16],
}

impl Drbg {
    fn new(seed: &[u8; 48]) -> Self {
        let mut drbg = Drbg {
            key: [0; 32],
            v: [0; 16],
        };
        drbg.update(seed);
        drbg
    }

    fn next_block(&mut self) -> [u8; 16] {
        self.v = u128::from_be_bytes(self.v).wrapping_add(1).to_be_bytes();
        let mut block = Array::from(self.v);
        Aes256::new(&self.key.into()).encrypt_block(&mut block);
        block.into()
    }

    fn update(&mut self, data: &[u8; 48]) {
        let t: Vec<u8> = (0..3)
            .flat_map(|_| self.next_block())
            .zip(data)
            .map(|(a, b)| a ^ b)
            .collect();
        self.key.copy_from_slice(&t[..32]);
        self.v.copy_from_slice(&t[32..]);
    }
}

impl TryRng for Drbg {
    type Error = Infallible;

    fn try_next_u32(&mut self) -> Result<u32, Infallible> {
        utils::next_word_via_fill(self)
    }

    fn try_next_u64(&mut self) -> Result<u64, Infallible> {
        utils::next_word_via_fill(self)
    }

    fn try_fill_bytes(&mut self, out: &mut [u8]) -> Result<(), Infallible> {
        for chunk in out.chunks_mut(16) {
            chunk.copy_from_slice(&self.next_block()[..chunk.len()]);
        }
        self.update(&[0; 48]);
        Ok(())
    }
}

impl TryCryptoRng for Drbg {}

/// Digests of the official test vectors, for both public key formats.
fn rsp_digests(p: &'static Params) -> [String; 2] {
    let hex = |bytes: &[u8]| Hex::encode_to_string(bytes).unwrap().to_ascii_uppercase();
    let mut rsps = ["classic", "pkc"].map(|variant| {
        let mut rsp = hmac_sha256::Hash::new();
        rsp.update(format!("# {}\n\n", p.name.replace("classic", variant)));
        rsp
    });
    let mut entropy = Drbg::new(&core::array::from_fn(|i| i as u8));
    for count in 0..100 {
        let mut seed = [0; 48];
        entropy.fill_bytes(&mut seed);
        let mut msg = vec![0; 33 * (count + 1)];
        entropy.fill_bytes(&mut msg);

        let mut rng = Drbg::new(&seed);
        let (pk, sk) = p.keypair(&mut rng);
        let sig = sk.sign(&msg, &mut rng).unwrap();
        pk.verify(&msg, &sig).unwrap();
        let sm = [&msg[..], &sig].concat();
        for (rsp, pk) in rsps
            .iter_mut()
            .zip([pk.as_bytes(), &sk.compressed_public_key()])
        {
            rsp.update(format!(
                "count = {count}\nseed = {}\nmlen = {}\nmsg = {}\npk = {}\nsk = {}\nsmlen = {}\nsm = {}\n\n",
                hex(&seed),
                msg.len(),
                hex(&msg),
                hex(pk),
                hex(sk.as_bytes()),
                sm.len(),
                hex(&sm),
            ));
        }
    }
    rsps.map(|rsp| Hex::encode_to_string(rsp.finalize()).unwrap())
}

macro_rules! kat {
    ($name:ident, $params:expr, $classic:literal, $pkc:literal) => {
        #[test]
        fn $name() {
            assert_eq!(rsp_digests(&$params), [$classic, $pkc]);
        }
    };
}

kat!(
    kat_is,
    UOV_IS,
    "009a5a002c1e385055e596cb1d2a5100718770378255a15fa08884f6cb84e00d",
    "5a8219aaed55759825e86b78991fcb25d09985aaa9ffbb0001b2e6e0c9c5a944"
);
kat!(
    kat_ip,
    UOV_IP,
    "0ff65c2284215009dfecf873128d6dafa35d4b73d1873da27c9eb87a36a478dd",
    "cf1de4ef6b4ec3476b36889b355423fa1dc01f18853d239fea5925028153f592"
);
kat!(
    kat_iii,
    UOV_III,
    "908facfe4f24e549693cbb67507c14a07fab8f0f8cf5d654998a19d27567eecc",
    "a03105ede4ed28ab5fea8d477768066022da2a5fc81341b1b300c791ef7ac288"
);
kat!(
    kat_v,
    UOV_V,
    "5bb6ce23a48242e941ed39a28df90d600f5c7b8a00f4150eba04a778d6f2eda9",
    "7f15d71bafdf154dbd2fe2daacf1307179d905434a21f58009e5dc4deb17bdcd"
);
