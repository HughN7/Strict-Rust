pub fn bad_block() {
    unsafe {
        let _x = 1_u32;
    }
}

#[unsafe(naked)]
pub extern "C" fn bad_naked() {
    core::arch::naked_asm!("ret");
}

unsafe extern "C" {
    pub fn ext_fn();
}
