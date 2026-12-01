fn main() {
    match std::env::args().nth(1).as_deref() {
        Some("noop") => {
            println!(
                r#"{{"product":"skills-sync","version":"0.2.0","changed":false,"managed":true,"outcome":"no_op","path":"/fixture/products/skills-sync/versions/0.2.0/skills-sync"}}"#
            );
            eprintln!("warning: fixture operation diagnostic");
            eprintln!("Checking the fixture installation before returning");
            eprintln!("[download] fixture progress");
            eprintln!("[1/10] fixture progress");
        }
        Some("updated") => println!(
            r#"{{"schema":"dev-tools-operation-result-v2","product":"example-tool","operation":"update_apply","outcome":"completed","changed":true,"installed_version":"2.0","available_version":"3.0","exit_code":0}}"#
        ),
        Some("deferred") => {
            println!(
                r#"UPDATE_ALL_ITEM {{"subject":"updated component","action":"update","outcome":"updated","before":"1.0","after":"2.0"}}"#
            );
            println!(
                r#"UPDATE_ALL_ITEM {{"subject":"\u001b[31mspoof","action":"update","outcome":"passed"}}"#
            );
            println!(
                r#"UPDATE_ALL_RESULT {{"outcome":"deferred","detail":"close the fixture application","current":"1.0","latest":"2.0"}}"#
            );
        }
        Some("unknown") => println!(
            r#"{{"schema":"dev-tools-operation-result-v2","product":"uncertain-tool","operation":"update_apply","outcome":"completed","changed":null,"installed_version":null,"available_version":"4.0","exit_code":0}}"#
        ),
        Some("failed") => {
            use std::io::Write;

            let invocations = std::env::args_os().nth(2).unwrap();
            std::fs::OpenOptions::new()
                .create(true)
                .append(true)
                .open(invocations)
                .unwrap()
                .write_all(b"invoked\n")
                .unwrap();
            println!(
                r#"UPDATE_ALL_ITEM {{"subject":"Fixture widget","action":"update","outcome":"updated","before":"1.5","after":"2.0"}}"#
            );
            println!(
                r#"UPDATE_ALL_ITEM {{"subject":"Fixture catalog","action":"inspect","outcome":"unchanged","before":"v3","after":"v3"}}"#
            );
            println!(
                r#"UPDATE_ALL_RESULT {{"outcome":"failed","detail":"fixture recorded partial effects before failing","current":"1.5","latest":"2.0"}}"#
            );
            std::process::exit(42);
        }
        _ => panic!("unknown fixture operation"),
    }
}
