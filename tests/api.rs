//! What a caller can and cannot do with the public types (docs/INTERFACE.md), checked at
//! compile time where it is a matter of traits. Adapted from the second independent
//! review's `api.rs`.
#![allow(dead_code)] // the probe's inherent constants (below)

use core::marker::PhantomData;
use sad_hqc::{
    decapsulate, encapsulate, generate_key_pair, Ciphertext, DecapsulationKey, EncapsulationKey,
    ExpandedDecapsulationKey, InvalidEncapsulationKey, SharedSecret,
};

// `Probe::<T>::CLONE` is the inherent constant (true) when `T: Clone`, else the trait's
// default (false): inherent items are looked up first. An inherent constant that no type
// here selects (no type is `Copy`) is never used, which is the point.
struct Probe<T>(PhantomData<T>);
trait No {
    const CLONE: bool = false;
    const COPY: bool = false;
    const EQ: bool = false;
    const DEFAULT: bool = false;
    const SEND_SYNC: bool = false;
}
impl<T> No for Probe<T> {}
impl<T: Clone> Probe<T> {
    const CLONE: bool = true;
}
impl<T: Copy> Probe<T> {
    const COPY: bool = true;
}
impl<T: PartialEq> Probe<T> {
    const EQ: bool = true;
}
impl<T: Default> Probe<T> {
    const DEFAULT: bool = true;
}
impl<T: Send + Sync> Probe<T> {
    const SEND_SYNC: bool = true;
}

macro_rules! traits {
    ($t:ty) => {
        (
            Probe::<$t>::CLONE,
            Probe::<$t>::COPY,
            Probe::<$t>::EQ,
            Probe::<$t>::DEFAULT,
            Probe::<$t>::SEND_SYNC,
        )
    };
}

/// A secret cannot be cloned, copied, compared with `==` or made by `Default` (so
/// `mem::take` does not compile); it can be sent to another thread. Public values can be
/// cloned and compared.
#[test]
fn what_the_types_implement() {
    // (Clone, Copy, PartialEq, Default, Send + Sync)
    let secret = (false, false, false, false, true);
    assert_eq!(traits!(SharedSecret), secret);
    assert_eq!(traits!(DecapsulationKey), secret);
    assert_eq!(traits!(ExpandedDecapsulationKey), secret);
    let public = (true, false, true, false, true);
    assert_eq!(traits!(EncapsulationKey), public);
    assert_eq!(traits!(Ciphertext), public);
}

/// Every type is one pointer wide: a move copies no key or secret byte.
#[test]
fn the_types_are_one_pointer() {
    let p = core::mem::size_of::<usize>();
    assert_eq!(core::mem::size_of::<SharedSecret>(), p);
    assert_eq!(core::mem::size_of::<DecapsulationKey>(), p);
    assert_eq!(core::mem::size_of::<ExpandedDecapsulationKey>(), p);
    assert_eq!(core::mem::size_of::<EncapsulationKey>(), p);
    assert_eq!(core::mem::size_of::<Ciphertext>(), p);
    assert_eq!(core::mem::size_of::<Option<SharedSecret>>(), p);
}

/// `Debug` prints no byte of any value; the error says what was wrong.
#[test]
fn debug_and_display() {
    let (ek, dk) = generate_key_pair(&[0x5A; 32]);
    let (ct, ss) = encapsulate(&ek, &[0xC3; 48]).expect("valid key");
    assert_eq!(format!("{dk:?}"), "DecapsulationKey(..)");
    assert_eq!(format!("{:?}", dk.expand()), "ExpandedDecapsulationKey(..)");
    assert_eq!(format!("{ss:?}"), "SharedSecret(..)");
    assert_eq!(format!("{ek:?}"), "EncapsulationKey(..)");
    assert_eq!(format!("{ct:?}"), "Ciphertext(..)");
    let mut bad = *ek.as_bytes();
    *bad.last_mut().expect("byte") |= 0x20;
    let err = encapsulate(&EncapsulationKey::from_bytes(&bad), &[0; 48]).expect_err("refused");
    assert_eq!(err, InvalidEncapsulationKey);
    assert!(!err.to_string().is_empty());
    let _: &dyn core::error::Error = &err;
}

/// Replacing and swapping secrets moves pointers; both values stay usable and equal to
/// what they were.
#[test]
fn replace_and_swap() {
    let (ek, dk) = generate_key_pair(&[1; 32]);
    let (ct, ss) = encapsulate(&ek, &[2; 48]).expect("valid key");
    let (ek2, dk2) = generate_key_pair(&[3; 32]);
    let (ct2, ss2) = encapsulate(&ek2, &[4; 48]).expect("valid key");
    let (want, want2) = (*ss.as_bytes(), *ss2.as_bytes());
    let (mut a, mut b) = (dk, dk2);
    core::mem::swap(&mut a, &mut b);
    assert_eq!(decapsulate(&b, &ct).as_bytes(), &want);
    assert_eq!(decapsulate(&a, &ct2).as_bytes(), &want2);
    let old = core::mem::replace(&mut a, DecapsulationKey::from_bytes(b.as_bytes()));
    assert_eq!(old.decapsulate(&ct2).as_bytes(), &want2);
    assert_eq!(a.decapsulate(&ct).as_bytes(), &want);
    assert_eq!(a.encapsulation_key(), ek);
}
