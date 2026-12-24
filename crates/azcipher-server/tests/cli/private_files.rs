//! Other accounts of the computer, when the data folder is in a place they can all change.
//! `icacls` shows `AU` for everyone who is signed in, and `FR` for reading.

use super::{Server, scratch};
use std::path::Path;
use std::process::Command;

fn permissions(path: &Path) -> String {
    let saved = scratch("permissions").join("saved");
    let mut icacls = Command::new("icacls");
    icacls.arg(path).arg("/save").arg(&saved);
    assert!(icacls.output().unwrap().status.success());
    let text = std::fs::read(saved).unwrap().into_iter();
    text.filter(|byte| *byte != 0).map(char::from).collect()
}

#[test]
fn others_cannot_use_the_data_folder_or_replace_the_certificate() {
    let shared = scratch("shared");
    let mut icacls = Command::new("icacls");
    icacls.arg(&shared).args(["/grant", "*S-1-5-11:(OI)(CI)M"]);
    assert!(icacls.output().unwrap().status.success());
    let existing = shared.join("existing");
    std::fs::create_dir(&existing).unwrap();
    assert!(permissions(&existing).contains(";;;AU)"));

    for (location, readable) in [(shared.join("new"), false), (existing, true)] {
        let server = Server::start(&["--tls-generate", "--location", location.to_str().unwrap()]);
        let (success, log) = server.stop();
        assert!(success, "{log}");
        let key = permissions(&location.join("local-ca.pem"));
        assert!(!key.contains(";;;AU)"), "{key}");
        let certificate = permissions(&location.join("azcipher-ca.pem"));
        assert_eq!(certificate.contains(";;;AU)"), readable, "{certificate}");
        assert_eq!(
            certificate.contains(";;FR;;;AU)"),
            readable,
            "{certificate}"
        );
    }
}
