//! CoreADI calls that need no answer from Apple. Set ICESTORE_COREADI to its path and
//! run `cargo test --release -- --include-ignored`.

use adi_core::{Error, Host, Session};

fn library() -> Vec<u8> {
    let path = std::env::var("ICESTORE_COREADI").expect("ICESTORE_COREADI is not set");
    std::fs::read(path).unwrap()
}

fn host() -> Host {
    Host {
        now_us: 1_700_000_000_000_000,
        host_uuid: std::array::from_fn(|i| i as u8 * 0x11),
        entropy: (0..4096).map(|i| (i * 7 + 3) as u8).collect(),
        files: Default::default(),
    }
}

fn junk512() -> Vec<u8> {
    (0..512).map(|i| i as u8).collect()
}

fn answers(s: &mut Session) {
    fn code<T: std::fmt::Debug>(r: Result<T, Error>) -> i32 {
        let e = r.unwrap_err();
        e.code().unwrap_or_else(|| panic!("{e}"))
    }
    assert_eq!(s.is_provisioned(-2), Ok(-45061));
    assert_eq!(code(s.otp(-2)), -45061);
    assert_eq!(code(s.begin(-2, &[])), -45032);
    assert_eq!(code(s.begin(-2, &junk512())), -45031);
    assert_eq!(code(s.sync(-2, &[0; 36])), -45061);
    assert_eq!(code(s.set_routing(-2, 17106176)), -45025);
}

#[test]
#[ignore = "needs ICESTORE_COREADI"]
fn fresh_machine_answers_like_the_reference() {
    let library = library();
    let mut s = Session::start(&library, host()).unwrap();
    println!("Initialize: {} instructions, store {:?}", s.instructions(), s.files().keys());
    answers(&mut s);
    println!("all calls: {} instructions", s.instructions());
}

#[test]
#[ignore = "needs ICESTORE_COREADI"]
fn saved_and_loaded_session_gives_the_same_answers() {
    let library = library();
    let mut s = Session::start(&library, host()).unwrap();
    let saved = s.save().unwrap();
    println!("saved session: {} bytes", saved.len());
    let mut t = Session::load(&library, &saved, host().now_us).unwrap();
    assert!(t.save().unwrap() == saved);
    answers(&mut s);
    answers(&mut t);
    assert_eq!(s.instructions(), t.instructions());
    assert!(t.save().unwrap() == s.save().unwrap());

    for n in [0, 7, 8, 100, saved.len() - 1] {
        assert!(matches!(Session::load(&library, &saved[..n], 0), Err(Error::Saved(_))));
    }
    let mut bad = saved.clone();
    bad[60] ^= 1;
    assert!(matches!(Session::load(&library, &bad, 0), Err(Error::Saved(_))));
}

#[test]
fn a_file_that_is_not_the_library_is_refused() {
    assert!(matches!(Session::start(b"nonsense", host()), Err(Error::Library(_))));
    assert!(matches!(Session::start(&[], host()), Err(Error::Library(_))));
}
