use super::*;
use hal::syscall::FxState;

fn tagged_regs(tag: u8) -> UserRegs {
    let (mut image, len) = FxState::new().to_sigframe();
    // XMM0 in the legacy region of both FXSAVE and XSAVE images.
    image[160..176].fill(tag);
    UserRegs {
        rax: u64::from(tag),
        fx_state: FxState::from_sigframe(&image[..len]).expect("valid XMM payload"),
        ..UserRegs::default()
    }
}

#[test]
fn lease_return_selects_fx_and_integer_registers_together() {
    let saved = tagged_regs(0x55);
    let live = tagged_regs(0xaa);
    assert_ne!(saved.fx_state.to_sigframe(), live.fx_state.to_sigframe());
    let mut t = SavedThread {
        owner_turn: false,
        tid: 7,
        wait_deadline: None,
        sig_blocked: 0,
        sig_pending: 0x100,
        regs: saved,
        child_tidptr: 0,
        flags: 0,
    };

    // A signal-only return keeps the lease-time image.
    apply_return(&mut t, None, 0x400, true);
    assert_eq!(t.regs.rax, saved.rax);
    assert_eq!(t.regs.fx_state.to_sigframe(), saved.fx_state.to_sigframe());
    assert_eq!(t.sig_pending, 0x500);
    assert!(t.owner_turn);

    // A tick supplies a live image even without an owner turn.
    apply_return(&mut t, Some(live), 0, false);
    assert_eq!(t.regs.rax, live.rax);
    assert_eq!(t.regs.fx_state.to_sigframe(), live.fx_state.to_sigframe());
    assert_eq!(t.sig_pending, 0x500);
    assert!(!t.owner_turn);
}
