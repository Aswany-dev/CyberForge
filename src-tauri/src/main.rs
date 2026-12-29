#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

fn main() {
    if std::env::var("CYBERFORGE_SMOKE_TEST").as_deref() == Ok("1") {
        let verify_persistence =
            std::env::var("CYBERFORGE_SMOKE_TEST_VERIFY_PERSISTENCE").as_deref() == Ok("1");
        match cyberforge_lib::run_smoke_test(verify_persistence) {
            Ok(()) => std::process::exit(0),
            Err(err) => {
                eprintln!("CyberForge smoke test failed: {err}");
                std::process::exit(1);
            }
        }
    }
    cyberforge_lib::run();
}
