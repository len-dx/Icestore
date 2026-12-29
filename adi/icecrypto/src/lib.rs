//! Icestore's cryptography where Python's `cryptography` does not exist: in the native iOS app.
//!
//! One C function, so that Python can call it through ctypes. The input holds the operation's fields, each with its
//! length (32 bits, little-endian) in front. Nothing here may panic: that would end the app.

use aes_gcm::AesGcm;
use aes_gcm::aead::{Aead, KeyInit, Payload};
use cbc::cipher::block_padding::NoPadding;
use cbc::cipher::consts::{U12, U16};
use cbc::cipher::{BlockModeDecrypt, BlockModeEncrypt, InnerIvInit, KeyIvInit};
use chacha20poly1305::ChaCha20Poly1305;
use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};
use getrandom::SysRng;
use rsa::pkcs1::EncodeRsaPublicKey;
use rsa::pkcs8::{DecodePrivateKey, EncodePrivateKey};
use rsa::signature::SignatureEncoding;
use rsa::traits::PublicKeyParts;
use sha2::Sha256;
use x25519_dalek::{PublicKey, StaticSecret};

/// The input cannot be used.
const INPUT: i64 = -1;
/// The data does not fit the key.
const REFUSED: i64 = -2;
/// The output is longer than the room for it.
const ROOM: i64 = -3;

type Answer = Result<Vec<u8>, i64>;

/// # Safety
/// `input` holds `input_len` bytes, and `out` has room for `room`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn ice_crypto(op: u32, input: *const u8, input_len: usize, out: *mut u8, room: usize) -> i64 {
    if input.is_null() || out.is_null() {
        return INPUT;
    }
    // SAFETY: the caller promises it.
    let input = unsafe { std::slice::from_raw_parts(input, input_len) };
    match fields(input).ok_or(INPUT).and_then(|f| run(op, &f)) {
        Err(code) => code,
        Ok(answer) if answer.len() > room => ROOM,
        Ok(answer) => {
            // SAFETY: there is room for it, and it is a buffer of our own.
            unsafe { std::ptr::copy_nonoverlapping(answer.as_ptr(), out, answer.len()) };
            answer.len() as i64
        }
    }
}

fn fields(mut data: &[u8]) -> Option<Vec<&[u8]>> {
    let mut found = Vec::new();
    while !data.is_empty() {
        let (size, rest) = data.split_first_chunk::<4>()?;
        let (field, rest) = rest.split_at_checked(u32::from_le_bytes(*size) as usize)?;
        found.push(field);
        data = rest;
    }
    Some(found)
}

pub fn run(op: u32, fields: &[&[u8]]) -> Answer {
    match (op, fields) {
        (1, [kind, key, iv, data]) => decrypt(kind, key, iv, data),
        (2, [key, iv, data]) => match key.len() {
            16 => encrypt(cbc::Encryptor::<aes::Aes128>::new_from_slices(key, iv), data),
            32 => encrypt(cbc::Encryptor::<aes::Aes256>::new_from_slices(key, iv), data),
            _ => Err(INPUT),
        },
        (3, [key, nonce, sealed, aad]) => match (key.len(), nonce.len()) {
            (16, 12) => open(AesGcm::<aes::Aes128, U12>::new_from_slice(key), nonce, sealed, aad),
            (32, 12) => open(AesGcm::<aes::Aes256, U12>::new_from_slice(key), nonce, sealed, aad),
            (16, 16) => open(AesGcm::<aes::Aes128, U16>::new_from_slice(key), nonce, sealed, aad),
            (32, 16) => open(AesGcm::<aes::Aes256, U16>::new_from_slice(key), nonce, sealed, aad),
            _ => Err(INPUT),
        },
        (4, [key, nonce, data, aad]) => ChaCha20Poly1305::new_from_slice(key)
            .map_err(|_| INPUT)?
            .encrypt((*nonce).try_into().map_err(|_| INPUT)?, Payload { msg: data, aad })
            .map_err(|_| INPUT),
        (5, [key, nonce, sealed, aad]) => open(ChaCha20Poly1305::new_from_slice(key), nonce, sealed, aad),
        (6, [seed]) => Ok(ed(seed)?.verifying_key().to_bytes().to_vec()),
        (7, [seed, message]) => Ok(ed(seed)?.sign(message).to_bytes().to_vec()),
        (8, [public, signature, message]) => {
            let public = VerifyingKey::from_bytes(&whole(public)?).map_err(|_| REFUSED)?;
            let signature = Signature::from_slice(signature).map_err(|_| REFUSED)?;
            public.verify_strict(message, &signature).map_err(|_| REFUSED)?;
            Ok(Vec::new())
        }
        (9, [private]) => Ok(PublicKey::from(&StaticSecret::from(whole(private)?)).to_bytes().to_vec()),
        (10, [private, public]) => {
            let shared = StaticSecret::from(whole(private)?).diffie_hellman(&PublicKey::from(whole(public)?));
            if shared.was_contributory() { Ok(shared.to_bytes().to_vec()) } else { Err(REFUSED) }
        }
        (11, []) => {
            let key = rsa::PrivateKey::new(&mut SysRng, 2048).map_err(|_| REFUSED)?;
            Ok(key.to_pkcs8_der().map_err(|_| REFUSED)?.as_bytes().to_vec())
        }
        (12, [der]) => {
            Ok(rsa_key(der)?.to_public_key().to_pkcs1_der().map_err(|_| REFUSED)?.as_bytes().to_vec())
        }
        (13, [der, data]) => {
            let key = rsa::pkcs1v15::SigningKey::<Sha256>::new(rsa_key(der)?);
            Ok(rsa::signature::Signer::try_sign(&key, data).map_err(|_| REFUSED)?.to_vec())
        }
        _ => Err(INPUT),
    }
}

fn decrypt(kind: &[u8], key: &[u8], iv: &[u8], data: &[u8]) -> Answer {
    fn work<D: BlockModeDecrypt, E>(cipher: Result<D, E>, data: &[u8]) -> Answer {
        cipher.map_err(|_| INPUT)?.decrypt_padded_vec::<NoPadding>(data).map_err(|_| INPUT)
    }
    match (kind, key.len()) {
        (b"aes", 16) => work(cbc::Decryptor::<aes::Aes128>::new_from_slices(key, iv), data),
        (b"aes", 24) => work(cbc::Decryptor::<aes::Aes192>::new_from_slices(key, iv), data),
        (b"aes", 32) => work(cbc::Decryptor::<aes::Aes256>::new_from_slices(key, iv), data),
        (b"3des", 24) => work(cbc::Decryptor::<des::TdesEde3>::new_from_slices(key, iv), data),
        (b"rc2", 5 | 16) => {
            let cipher = rc2::Rc2::new_with_eff_key_len(key, key.len() * 8);
            work(cbc::Decryptor::inner_iv_slice_init(cipher, iv), data)
        }
        _ => Err(INPUT),
    }
}

fn encrypt<C: BlockModeEncrypt, E>(cipher: Result<C, E>, data: &[u8]) -> Answer {
    let cipher = cipher.map_err(|_| INPUT)?;
    if data.len() % C::block_size() != 0 {
        return Err(INPUT);
    }
    Ok(cipher.encrypt_padded_vec::<NoPadding>(data))
}

fn open<C: Aead, E>(cipher: Result<C, E>, nonce: &[u8], sealed: &[u8], aad: &[u8]) -> Answer {
    let nonce = nonce.try_into().map_err(|_| INPUT)?;
    cipher.map_err(|_| INPUT)?.decrypt(nonce, Payload { msg: sealed, aad }).map_err(|_| REFUSED)
}

fn whole(data: &[u8]) -> Result<[u8; 32], i64> {
    data.try_into().map_err(|_| INPUT)
}

fn ed(seed: &[u8]) -> Result<SigningKey, i64> {
    Ok(SigningKey::from_bytes(&whole(seed)?))
}

/// Large enough and not absurd: the size comes from a file.
fn rsa_key(der: &[u8]) -> Result<rsa::PrivateKey, i64> {
    let key = rsa::PrivateKey::from_pkcs8_der(der).map_err(|_| REFUSED)?;
    if (128..=512).contains(&key.size()) { Ok(key) } else { Err(REFUSED) }
}
