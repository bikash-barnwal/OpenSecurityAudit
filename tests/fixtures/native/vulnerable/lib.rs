pub fn first(data: *const u8) -> u8 {
    unsafe { *data } // expect: native.unsafe-block
}
