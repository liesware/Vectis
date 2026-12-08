#[path = "../fuzz_targets/input_common.rs"]
mod input_common;

use input_common::require_success;

#[test]
fn success_returns_the_owned_value() {
    let value = Box::new([1, 2, 3]);
    let address = value.as_ref() as *const [i32; 3];
    let returned = require_success::<_, ()>(Ok(value), "valid operation must succeed");
    assert_eq!(returned.as_ref() as *const [i32; 3], address);
    assert_eq!(*returned, [1, 2, 3]);
}

#[test]
fn failure_panics_with_only_the_static_context() {
    const CANARY: &str = "synthetic-secret-positive-oracle-canary";
    const CONTEXT: &str = "constructed valid operation must succeed";

    let panic = std::panic::catch_unwind(|| require_success::<(), _>(Err(CANARY), CONTEXT))
        .expect_err("an unexpected error must not be ignored");
    let message = panic
        .downcast_ref::<String>()
        .map(String::as_str)
        .or_else(|| panic.downcast_ref::<&str>().copied())
        .expect("panic must contain the operation context");

    assert_eq!(message, CONTEXT);
    assert!(!message.contains(CANARY));
}

#[test]
#[should_panic(expected = "error without formatting traits must still fail")]
fn failure_does_not_require_error_formatting() {
    struct UnformattableError;

    require_success::<(), _>(
        Err(UnformattableError),
        "error without formatting traits must still fail",
    );
}
