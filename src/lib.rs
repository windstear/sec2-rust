//! ESP-IDF 5.5 SEC2 patch 1 client. One Client per connection; never replay a frame.
//! Call start with 32 fresh OS CSPRNG bytes. Exchange full frames on prov-session
//! twice, then alternate seal/open on prov-config or prov-scan. Drop on transport errors.
#![allow(long_running_const_eval)]
use aes_gcm::{Aes256Gcm, KeyInit, aead::Aead};
use crypto_bigint::{Encoding, U256, U1536, U3072, impl_modulus, modular::constant_mod::Residue};
use prost::Message;
use sha2::{Digest, Sha512};
use subtle::ConstantTimeEq;
use zeroize::Zeroizing;
pub mod wire {
    include!(concat!(env!("OUT_DIR"), "/_.rs"));
}
use wire::{sec2_payload::Payload as P, session_data::Proto::Sec2, *};
#[cfg(target_arch = "wasm32")]
mod wasm;
impl_modulus!(Group, U3072, include_str!("group.hex"));
type Mod = Residue<Group, { U3072::LIMBS }>;
const N: U3072 = U3072::from_be_hex(include_str!("group.hex"));
fn hash(parts: &[&[u8]]) -> [u8; 64] {
    let mut h = Sha512::new();
    for p in parts {
        h.update(p)
    }
    h.finalize().into()
}
fn minimal(b: &[u8]) -> &[u8] {
    &b[b.iter().position(|&v| v != 0).unwrap_or(b.len())..]
}
fn number(b: &[u8]) -> U1536 {
    let mut a = Zeroizing::new([0; 192]);
    a[192 - b.len()..].copy_from_slice(b);
    U1536::from_be_slice(&a[..])
}
fn packet(msg: i32, p: P) -> Vec<u8> {
    SessionData {
        sec_ver: 2,
        proto: Some(Sec2(Sec2Payload {
            msg,
            payload: Some(p),
        })),
    }
    .encode_to_vec()
}
fn response(b: &[u8], m: i32) -> Result<P> {
    if b.len() > 1024 {
        return Err(Error::Frame);
    }
    match SessionData::decode(b) {
        Ok(SessionData {
            sec_ver: 2,
            proto:
                Some(Sec2(Sec2Payload {
                    msg,
                    payload: Some(p),
                })),
        }) if msg == m => Ok(p),
        _ => Err(Error::Frame),
    }
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(i32)]
pub enum Error {
    State = 1,
    Frame,
    Auth,
    Input,
    Counter,
}
pub type Result<T> = std::result::Result<T, Error>;
struct Exchange {
    user: Vec<u8>,
    pass: Zeroizing<Vec<u8>>,
    a: Zeroizing<[u8; 32]>,
    public: [u8; 384],
}
struct Keys {
    key: Zeroizing<[u8; 32]>,
    proof: Zeroizing<[u8; 64]>,
}
struct Channel {
    key: Zeroizing<[u8; 32]>,
    iv: [u8; 12],
    waiting: bool,
}
enum Phase {
    Empty,
    Hello(Box<Exchange>),
    Confirm(Keys),
    Ready(Channel),
}
pub struct Client(Phase);
impl Default for Client {
    fn default() -> Self {
        Self(Phase::Empty)
    }
}
impl Client {
    /// Supply fresh secure randomness on every invocation, never a deterministic seed.
    pub fn start(&mut self, user: &[u8], pass: &[u8], random: &[u8]) -> Result<Vec<u8>> {
        self.0 = Phase::Empty;
        if !(1..=64).contains(&user.len())
            || !(1..=128).contains(&pass.len())
            || random.len() != 32
            || random.iter().all(|v| *v == 0)
        {
            return Err(Error::Input);
        }
        let a = Zeroizing::new(<[u8; 32]>::try_from(random).unwrap());
        let public = Mod::new(&U3072::from_u8(5))
            .pow(&U256::from_be_slice(&a[..]))
            .retrieve()
            .to_be_bytes();
        self.0 = Phase::Hello(Box::new(Exchange {
            user: user.to_vec(),
            pass: Zeroizing::new(pass.to_vec()),
            a,
            public,
        }));
        Ok(packet(
            0,
            P::Sc0(S2SessionCmd0 {
                client_username: user.to_vec(),
                client_pubkey: minimal(&public).to_vec(),
            }),
        ))
    }
    pub fn challenge(&mut self, data: &[u8]) -> Result<Vec<u8>> {
        let Phase::Hello(e) = std::mem::replace(&mut self.0, Phase::Empty) else {
            return Err(Error::State);
        };
        let P::Sr0(r) = response(data, 1)? else {
            return Err(Error::Frame);
        };
        if r.status != 0 {
            return Err(Error::Auth);
        }
        let s = &r.device_salt;
        let b = &r.device_pubkey;
        if s.len() != 16 || b.is_empty() || b.len() > 384 {
            return Err(Error::Frame);
        }
        let mut padded = [0; 384];
        padded[384 - b.len()..].copy_from_slice(b);
        let big_b = U3072::from_be_slice(&padded);
        if big_b == U3072::ZERO || big_b >= N {
            return Err(Error::Frame);
        }
        let g = U3072::from_u8(5);
        let n = N.to_be_bytes();
        let gb = g.to_be_bytes();
        let k = hash(&[&n, &gb]);
        let mut kb = [0; 384];
        kb[320..].copy_from_slice(&k);
        let u = number(&hash(&[&e.public, &padded]));
        if u == U1536::ZERO {
            return Err(Error::Frame);
        }
        let inner = Zeroizing::new(hash(&[&e.user, b":", &e.pass]));
        let x = Zeroizing::new(number(&hash(&[s, &inner[..]])));
        let base = Mod::new(&big_b)
            - Mod::new(&U3072::from_be_slice(&kb)) * Mod::new(&g).pow_bounded_exp(&x, 512);
        if base == Mod::ZERO {
            return Err(Error::Auth);
        }
        let exponent = Zeroizing::new(u.wrapping_mul(&x).wrapping_add(&number(&e.a[..])));
        let shared = Zeroizing::new(
            base.pow_bounded_exp(&exponent, 1025)
                .retrieve()
                .to_be_bytes(),
        );
        let session = Zeroizing::new(hash(&[minimal(&shared[..])]));
        let mut xor = hash(&[&n]);
        for (v, w) in xor.iter_mut().zip(hash(&[&gb])) {
            *v ^= w;
        }
        let proof = hash(&[
            &xor,
            &hash(&[&e.user]),
            s,
            minimal(&e.public),
            minimal(b),
            &session[..],
        ]);
        self.0 = Phase::Confirm(Keys {
            key: Zeroizing::new(session[..32].try_into().unwrap()),
            proof: Zeroizing::new(hash(&[minimal(&e.public), &proof, &session[..]])),
        });
        Ok(packet(
            2,
            P::Sc1(S2SessionCmd1 {
                client_proof: proof.to_vec(),
            }),
        ))
    }
    pub fn finish(&mut self, data: &[u8]) -> Result<()> {
        let Phase::Confirm(keys) = std::mem::replace(&mut self.0, Phase::Empty) else {
            return Err(Error::State);
        };
        let P::Sr1(r) = response(data, 3)? else {
            return Err(Error::Frame);
        };
        if r.status != 0 || !bool::from(keys.proof[..].ct_eq(&r.device_proof)) {
            return Err(Error::Auth);
        }
        let iv: [u8; 12] = r.device_nonce.try_into().map_err(|_| Error::Frame)?;
        if iv[8..] != 1u32.to_be_bytes() {
            return Err(Error::Counter);
        }
        self.0 = Phase::Ready(Channel {
            key: keys.key,
            iv,
            waiting: false,
        });
        Ok(())
    }
    pub fn seal(&mut self, data: &[u8]) -> Result<Vec<u8>> {
        self.transfer(data, false)
    }
    pub fn open(&mut self, data: &[u8]) -> Result<Vec<u8>> {
        self.transfer(data, true)
    }
    fn transfer(&mut self, data: &[u8], read: bool) -> Result<Vec<u8>> {
        let Phase::Ready(mut c) = std::mem::replace(&mut self.0, Phase::Empty) else {
            return Err(Error::State);
        };
        if c.waiting != read {
            return Err(Error::State);
        }
        let next = u32::from_be_bytes(c.iv[8..].try_into().unwrap())
            .checked_add(1)
            .ok_or(Error::Counter)?;
        let aes = Aes256Gcm::new((&*c.key).into());
        let iv = (&c.iv).into();
        let result = if read {
            aes.decrypt(iv, data)
        } else {
            aes.encrypt(iv, data)
        }
        .map_err(|_| Error::Auth)?;
        c.iv[8..].copy_from_slice(&next.to_be_bytes());
        c.waiting = !read;
        self.0 = Phase::Ready(c);
        Ok(result)
    }
}
