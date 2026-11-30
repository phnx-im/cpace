//! Group operations for the CPaceRistretto255 cipher suite (draft
//! section 7.2): scalar sampling, password-derived generator computation
//! and Diffie-Hellman operations with mandatory validity checks.

use curve25519_dalek::ristretto::{CompressedRistretto, RistrettoPoint};
use curve25519_dalek::scalar::Scalar;
use rand_core::CryptoRng;
use sha2::{Digest, Sha512};
use subtle::ConstantTimeEq;
use zeroize::{Zeroize, Zeroizing};

use crate::encoding::{Leb128, update_lv};
use crate::error::Error;
use crate::msg::ELEMENT_LEN;

pub(crate) const DSI: &[u8] = b"CPaceRistretto255";
pub(crate) const DSI_ISK: &[u8] = b"CPaceRistretto255_ISK";

/// SHA-512 input block size, the `s_in_bytes` suite parameter.
const S_IN_BYTES: usize = 128;

/// Samples a uniform scalar per the draft's recommended method: 32 random
/// bytes with the top four bits cleared, interpreted little-endian. The
/// result is below 2^252 and therefore already canonical mod the group
/// order, so the final reduction never changes the value.
pub(crate) fn sample_scalar<R: CryptoRng + ?Sized>(rng: &mut R) -> Scalar {
    let mut bytes = Zeroizing::new([0u8; 32]);
    rng.fill_bytes(bytes.as_mut());
    if let Some(top) = bytes.last_mut() {
        *top &= 0x0f;
    }
    Scalar::from_bytes_mod_order(*bytes)
}

/// Derives the password-dependent generator
/// `g = one_way_map(H(generator_string(DSI, PRS, CI, sid)))`.
///
/// The generator string is streamed straight into SHA-512 so no heap copy
/// of the password-related string is ever made.
pub(crate) fn calculate_generator(prs: &[u8], ci: &[u8], sid: &[u8]) -> RistrettoPoint {
    // Zero padding aligns the first hash block so that its output does not
    // depend on the (short, secret) password length position.
    let prs_lv_len = Leb128::encode(prs.len())
        .as_bytes()
        .len()
        .saturating_add(prs.len());
    let dsi_lv_len = Leb128::encode(DSI.len())
        .as_bytes()
        .len()
        .saturating_add(DSI.len());
    let len_zpad = S_IN_BYTES
        .saturating_sub(1)
        .saturating_sub(prs_lv_len)
        .saturating_sub(dsi_lv_len);

    let mut hash = Sha512::new();
    update_lv(&mut hash, DSI);
    update_lv(&mut hash, prs);
    hash.update(Leb128::encode(len_zpad).as_bytes());
    let zeros = [0u8; S_IN_BYTES];
    hash.update(zeros.get(..len_zpad).unwrap_or_default());
    update_lv(&mut hash, ci);
    update_lv(&mut hash, sid);

    let mut wide = [0u8; 64];
    wide.copy_from_slice(&hash.finalize());
    let generator = RistrettoPoint::from_uniform_bytes(&wide);
    wide.zeroize();
    generator
}

/// Computes the encoded public share `Y = y * g`.
#[expect(
    clippy::arithmetic_side_effects,
    reason = "group scalar multiplication is modular and cannot overflow"
)]
pub(crate) fn scalar_mult(y: &Scalar, generator: &RistrettoPoint) -> [u8; ELEMENT_LEN] {
    (y * generator).compress().to_bytes()
}

/// Computes the encoded shared point `K = y * decode(peer)`.
///
/// Per draft section 9, the protocol MUST abort when the peer element does
/// not decode or when K is the neutral element. Both cases collapse into
/// the single [`Error::InvalidPeerElement`] so callers cannot accidentally
/// treat them differently.
#[expect(
    clippy::arithmetic_side_effects,
    reason = "group scalar multiplication is modular and cannot overflow"
)]
pub(crate) fn scalar_mult_vfy(
    y: &Scalar,
    peer: &[u8; ELEMENT_LEN],
) -> Result<Zeroizing<[u8; ELEMENT_LEN]>, Error> {
    let Some(point) = CompressedRistretto(*peer).decompress() else {
        return Err(Error::InvalidPeerElement);
    };
    let k = Zeroizing::new((y * point).compress().to_bytes());
    let is_identity: bool = k.ct_eq(&[0u8; ELEMENT_LEN]).into();
    if is_identity {
        return Err(Error::InvalidPeerElement);
    }
    Ok(k)
}

#[cfg(test)]
mod tests {
    #![expect(
        clippy::unwrap_used,
        reason = "unwrap on fixed vectors is fine in tests"
    )]

    use alloc::vec::Vec;

    use curve25519_dalek::scalar::Scalar;
    use sha2::{Digest, Sha512};

    use super::{DSI, calculate_generator, scalar_mult, scalar_mult_vfy};
    use crate::encoding::{lv_cat, prepend_len_into};
    use crate::error::Error;

    fn hex(s: &str) -> Vec<u8> {
        let mut out = Vec::new();
        for pair in s.as_bytes().chunks_exact(2) {
            let digits = core::str::from_utf8(pair).unwrap();
            out.push(u8::from_str_radix(digits, 16).unwrap());
        }
        out
    }

    fn scalar(bytes: &[u8]) -> Scalar {
        let mut buf = [0u8; 32];
        buf.copy_from_slice(bytes);
        Scalar::from_bytes_mod_order(buf)
    }

    const PRS: &[u8] = b"Password";
    const CI_HEX: &str = "0b415f696e69746961746f720b425f726573706f6e646572";
    const SID_HEX: &str = "7e4b4791d6a8ef019b936c79fb7f2c57";

    // Appendix B.3.1: generator string, hash and encoded generator.
    #[test]
    fn generator_vector() {
        let ci = hex(CI_HEX);
        let sid = hex(SID_HEX);

        let expected_string = hex("11435061636552697374726574746f3235350850617373776f726464\
             00000000000000000000000000000000000000000000000000000000\
             00000000000000000000000000000000000000000000000000000000\
             00000000000000000000000000000000000000000000000000000000\
             00000000000000000000000000000000180b415f696e69746961746f\
             720b425f726573706f6e646572107e4b4791d6a8ef019b936c79fb7f\
             2c57");
        let zeros = [0u8; 100];
        let gen_string = lv_cat(&[DSI, PRS, &zeros, &ci, &sid]);
        assert_eq!(gen_string, expected_string);

        let expected_hash = hex("da6d3ddc8802fca9058755ffd3ebde08a9c2c74945901a258482a288\
             b6663af06bf645c93cd1c51512307199c80e84908916d983b34af772\
             05f90851a657ee27");
        assert_eq!(Sha512::digest(&gen_string).as_slice(), expected_hash);

        let expected_g = hex("222b6b195fe84b1652badb6f6a3ae3d24341e7306967f0b8115b40d5\
             698c7e56");
        let g = calculate_generator(PRS, &ci, &sid);
        assert_eq!(g.compress().to_bytes().as_slice(), expected_g);
    }

    // Appendix B.3.2 / B.3.3: public shares from fixed scalars.
    #[test]
    fn public_share_vectors() {
        let ci = hex(CI_HEX);
        let sid = hex(SID_HEX);
        let g = calculate_generator(PRS, &ci, &sid);

        let ya = scalar(&hex(
            "da3d23700a9e5699258aef94dc060dfda5ebb61f02a5ea77fad53f4f\
             f0976d08",
        ));
        let expected_ya = hex("d6bac480f2c386c394efc7c47adb9925dcd2630b64f240c50f8d0eec\
             482b9157");
        assert_eq!(scalar_mult(&ya, &g).as_slice(), expected_ya);

        let yb = scalar(&hex(
            "d2316b454718c35362d83d69df6320f38578ed5984651435e2949762\
             d900b80d",
        ));
        let expected_yb = hex("3ea7e0b19560d7c0b0f5734f63b955286dfa8232b5ebe63324e2d9e7\
             433f7258");
        assert_eq!(scalar_mult(&yb, &g).as_slice(), expected_yb);
    }

    // Appendix B.3.10: valid scalar_mult_vfy input.
    #[test]
    fn scalar_mult_vfy_valid_vector() {
        let s = scalar(&hex(
            "7cd0e075fa7955ba52c02759a6c90dbbfc10e6d40aea8d283e407d88\
             cf538a05",
        ));
        let mut x = [0u8; 32];
        x.copy_from_slice(&hex(
            "2c3c6b8c4f3800e7aef6864025b4ed79bd599117e427c41bd47d93d6\
             54b4a51c",
        ));
        let expected = hex("7c13645fe790a468f62c39beb7388e541d8405d1ade69d1778c5fe3e\
             7f6b600e");
        let k = scalar_mult_vfy(&s, &x).unwrap();
        assert_eq!(k.as_slice(), expected);
    }

    // Appendix B.3.11: invalid inputs MUST be rejected.
    #[test]
    fn scalar_mult_vfy_invalid_vectors() {
        let s = scalar(&hex(
            "7cd0e075fa7955ba52c02759a6c90dbbfc10e6d40aea8d283e407d88\
             cf538a05",
        ));

        let mut y_i1 = [0u8; 32];
        y_i1.copy_from_slice(&hex(
            "2b3c6b8c4f3800e7aef6864025b4ed79bd599117e427c41bd47d93d6\
             54b4a51c",
        ));
        assert_eq!(
            scalar_mult_vfy(&s, &y_i1).unwrap_err(),
            Error::InvalidPeerElement
        );

        let y_i2 = [0u8; 32];
        assert_eq!(
            scalar_mult_vfy(&s, &y_i2).unwrap_err(),
            Error::InvalidPeerElement
        );
    }

    // RFC 9496 Appendix A.2: encodings that MUST be rejected by ristretto255
    // decoding, so a peer sending any of them must cause an abort.
    const RFC9496_INVALID_ENCODINGS: &[&str] = &[
        // Non-canonical field encodings.
        "00ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff",
        "ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
        "f3ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
        "edffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
        // Negative field elements.
        "0100000000000000000000000000000000000000000000000000000000000000",
        "01ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
        "ed57ffd8c914fb201471d1c3d245ce3c746fcbe63a3679d51b6a516ebebe0e20",
        "c34c4e1826e5d403b78e246e88aa051c36ccf0aafebffe137d148a2bf9104562",
        "c940e5a4404157cfb1628b108db051a8d439e1a421394ec4ebccb9ec92a8ac78",
        "47cfc5497c53dc8e61c91d17fd626ffb1c49e2bca94eed052281b510b1117a24",
        "f1c6165d33367351b0da8f6e4511010c68174a03b6581212c71c0e1d026c3c72",
        "87260f7a2f12495118360f02c26a470f450dadf34a413d21042b43b9d93e1309",
        // Non-square x^2.
        "26948d35ca62e643e26a83177332e6b6afeb9d08e4268b650f1f5bbd8d81d371",
        "4eac077a713c57b4f4397629a4145982c661f48044dd3f96427d40b147d9742f",
        "de6a7b00deadc788eb6b6c8d20c0ae96c2f2019078fa604fee5b87d6e989ad7b",
        "bcab477be20861e01e4a0e295284146a510150d9817763caf1a6f4b422d67042",
        "2a292df7e32cababbd9de088d1d1abec9fc0440f637ed2fba145094dc14bea08",
        "f4a9e534fc0d216c44b218fa0c42d99635a0127ee2e53c712f70609649fdff22",
        "8268436f8c4126196cf64b3c7ddbda90746a378625f9813dd9b8457077256731",
        "2810e5cbc2cc4d4eece54f61c6f69758e289aa7ab440b3cbeaa21995c2f4232b",
        // Negative x * y value.
        "3eb858e78f5a7254d8c9731174a94f76755fd3941c0ac93735c07ba14579630e",
        "a45fdc55c76448c049a1ab33f17023edfb2be3581e9c7aade8a6125215e04220",
        "d483fe813c6ba647ebbfd3ec41adca1c6130c2beeee9d9bf065c8d151c5f396e",
        "8a2e1d30050198c65a54483123960ccc38aef6848e1ec8f5f780e8523769ba32",
        "32888462f8b486c68ad7dd9610be5192bbeaf3b443951ac1a8118419d9fa097b",
        "227142501b9d4355ccba290404bde41575b037693cef1f438c47f8fbf35d1165",
        "5c37cc491da847cfeb9281d407efc41e15144c876e0170b499a96a22ed31e01e",
        "445425117cb8c90edcbc7c1cc0e74f747f2c1efa5630a967c64f287792a48a4b",
        // s = -1, which causes y = 0.
        "ecffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
    ];

    #[test]
    fn scalar_mult_vfy_rejects_rfc9496_invalid_encodings() {
        let s = scalar(&hex(
            "7cd0e075fa7955ba52c02759a6c90dbbfc10e6d40aea8d283e407d88\
             cf538a05",
        ));
        for encoding in RFC9496_INVALID_ENCODINGS {
            let mut peer = [0u8; 32];
            peer.copy_from_slice(&hex(encoding));
            assert_eq!(
                scalar_mult_vfy(&s, &peer),
                Err(Error::InvalidPeerElement),
                "accepted invalid encoding {encoding}"
            );
        }
    }

    // RFC 9496 Appendix A.3: element derivation (`from_uniform_bytes`), the
    // one-way map behind `calculate_generator`. The last four inputs all
    // map to the same element.
    const RFC9496_UNIFORM_BYTES: &[(&str, &str)] = &[
        (
            "5d1be09e3d0c82fc538112490e35701979d99e06ca3e2b5b54bffe8b4dc772c1\
             4d98b696a1bbfb5ca32c436cc61c16563790306c79eaca7705668b47dffe5bb6",
            "3066f82a1a747d45120d1740f14358531a8f04bbffe6a819f86dfe50f44a0a46",
        ),
        (
            "f116b34b8f17ceb56e8732a60d913dd10cce47a6d53bee9204be8b44f6678b27\
             0102a56902e2488c46120e9276cfe54638286b9e4b3cdb470b542d46c2068d38",
            "f26e5b6f7d362d2d2a94c5d0e7602cb4773c95a2e5c31a64f133189fa76ed61b",
        ),
        (
            "8422e1bbdaab52938b81fd602effb6f89110e1e57208ad12d9ad767e2e25510c\
             27140775f9337088b982d83d7fcf0b2fa1edffe51952cbe7365e95c86eaf325c",
            "006ccd2a9e6867e6a2c5cea83d3302cc9de128dd2a9a57dd8ee7b9d7ffe02826",
        ),
        (
            "ac22415129b61427bf464e17baee8db65940c233b98afce8d17c57beeb7876c2\
             150d15af1cb1fb824bbd14955f2b57d08d388aab431a391cfc33d5bafb5dbbaf",
            "f8f0c87cf237953c5890aec3998169005dae3eca1fbb04548c635953c817f92a",
        ),
        (
            "165d697a1ef3d5cf3c38565beefcf88c0f282b8e7dbd28544c483432f1cec767\
             5debea8ebb4e5fe7d6f6e5db15f15587ac4d4d4a1de7191e0c1ca6664abcc413",
            "ae81e7dedf20a497e10c304a765c1767a42d6e06029758d2d7e8ef7cc4c41179",
        ),
        (
            "a836e6c9a9ca9f1e8d486273ad56a78c70cf18f0ce10abb1c7172ddd605d7fd2\
             979854f47ae1ccf204a33102095b4200e5befc0465accc263175485f0e17ea5c",
            "e2705652ff9f5e44d3e841bf1c251cf7dddb77d140870d1ab2ed64f1a9ce8628",
        ),
        (
            "2cdc11eaeb95daf01189417cdddbf95952993aa9cb9c640eb5058d09702c7462\
             2c9965a697a3b345ec24ee56335b556e677b30e6f90ac77d781064f866a3c982",
            "80bd07262511cdde4863f8a7434cef696750681cb9510eea557088f76d9e5065",
        ),
        (
            "edffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff\
             1200000000000000000000000000000000000000000000000000000000000000",
            "304282791023b73128d277bdcb5c7746ef2eac08dde9f2983379cb8e5ef0517f",
        ),
        (
            "edffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f\
             ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff",
            "304282791023b73128d277bdcb5c7746ef2eac08dde9f2983379cb8e5ef0517f",
        ),
        (
            "0000000000000000000000000000000000000000000000000000000000000080\
             ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
            "304282791023b73128d277bdcb5c7746ef2eac08dde9f2983379cb8e5ef0517f",
        ),
        (
            "0000000000000000000000000000000000000000000000000000000000000000\
             1200000000000000000000000000000000000000000000000000000000000080",
            "304282791023b73128d277bdcb5c7746ef2eac08dde9f2983379cb8e5ef0517f",
        ),
    ];

    #[test]
    fn from_uniform_bytes_rfc9496_vectors() {
        for (input, expected) in RFC9496_UNIFORM_BYTES {
            let mut wide = [0u8; 64];
            wide.copy_from_slice(&hex(input));
            let point = curve25519_dalek::ristretto::RistrettoPoint::from_uniform_bytes(&wide);
            assert_eq!(
                point.compress().to_bytes().as_slice(),
                hex(expected),
                "wrong element for input {input}"
            );
        }
    }

    #[test]
    fn zero_padding_boundary() {
        // A PRS of 109 bytes fills the first block exactly (18 + 110 = 128,
        // len_zpad = 0); longer PRS values must also work with no padding.
        for prs_len in [0usize, 108, 109, 110, 200] {
            let prs = alloc::vec![0x50u8; prs_len];
            let mut expected = Vec::new();
            prepend_len_into(&mut expected, DSI);
            prepend_len_into(&mut expected, &prs);
            let len_zpad = 128usize.saturating_sub(1).saturating_sub(expected.len());
            let zeros = alloc::vec![0u8; len_zpad];
            prepend_len_into(&mut expected, &zeros);
            prepend_len_into(&mut expected, b"ci");
            prepend_len_into(&mut expected, b"sid");

            let mut wide = [0u8; 64];
            wide.copy_from_slice(&Sha512::digest(&expected));
            let want = curve25519_dalek::ristretto::RistrettoPoint::from_uniform_bytes(&wide);
            assert_eq!(calculate_generator(&prs, b"ci", b"sid"), want);
        }
    }
}
