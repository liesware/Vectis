#[allow(dead_code)]
pub fn require_success<T, E>(result: Result<T, E>, context: &'static str) -> T {
    match result {
        Ok(value) => value,
        Err(_) => panic!("{context}"),
    }
}

#[allow(dead_code)]
pub fn assert_public_error_is_clean<T, E: std::fmt::Display>(result: Result<T, E>) {
    if let Err(err) = result {
        let text = err.to_string();
        assert!(!text.chars().any(char::is_control));
    }
}
