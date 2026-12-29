//! Checks against Apple's real file. Set ICESTORE_COREADI to its path and
//! run `cargo test --release -- --include-ignored`.

use adi_core::{macho, memory::Memory};

#[test]
#[ignore = "needs ICESTORE_COREADI"]
fn loads_the_real_library() {
    let path = std::env::var("ICESTORE_COREADI").expect("ICESTORE_COREADI is not set");
    let file = std::fs::read(path).unwrap();
    let image = macho::Image::parse(&file).unwrap();
    assert_eq!(image.segments.len(), 3);
    assert_eq!(image.binds.len(), 53);
    let mut mem = Memory::new();
    macho::load(&image, &file, &mut mem, &mut |_| 0).unwrap();
    assert_eq!(mem.bytes(0x979A0, 16).unwrap(), file[0x979A0..0x979B0]);
}
