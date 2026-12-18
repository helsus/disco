//! Golden files: tests/golden/<case>/config.toml renders to the files beside it.
//! `UPDATE_GOLDEN=1` rewrites them.

use std::fs;
use std::path::Path;

use super::autoconfig::{self, Version};
use super::{autodiscover, mobileconfig, pacc};
use crate::address::{Address, Domain};
use crate::config;
use crate::dns::{self, Autodiscover};
use crate::testing::well_formed;

#[test]
fn golden() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/golden");
    let mut cases = 0;
    for entry in fs::read_dir(&root).unwrap() {
        let dir = entry.unwrap().path();
        let text = fs::read_to_string(dir.join("config.toml")).unwrap();
        let (c, report) = config::parse("config.toml", text).unwrap();
        compare(&dir.join("warnings.txt"), report.to_string().as_bytes());
        let provider = &c.catalog.providers()[0];
        let domain = provider.primary_domain().unwrap();
        let got = autoconfig::render(provider, domain, Version::V1_1).unwrap();
        well_formed(&got);
        compare(&dir.join("autoconfig.xml"), &got);
        let address = Address::parse(&format!("user@{domain}")).unwrap();
        let pox = autodiscover::render(provider, Some(&address)).unwrap();
        well_formed(&pox);
        compare(&dir.join("autodiscover.xml"), &pox);
        let profile = mobileconfig::render(provider, Some(&address)).unwrap();
        well_formed(&profile);
        compare(&dir.join("profile.mobileconfig"), &profile);
        // What `[sign]` signs once and serves to everyone.
        let anyone = mobileconfig::render(provider, None).unwrap();
        well_formed(&anyone);
        compare(&dir.join("profile-anyone.mobileconfig"), &anyone);
        let target = Domain::parse("disco.example.net").unwrap();
        let zone = dns::zone(provider, domain, &target, Autodiscover::Cname);
        compare(&dir.join("dns.zone"), zone.as_bytes());
        match pacc::render(provider) {
            Ok(json) => {
                compare(&dir.join("pacc.json"), &json);
                let digest = format!("{}\n", pacc::digest(&json));
                compare(&dir.join("pacc.digest"), digest.as_bytes());
            }
            Err(_) => assert!(!dir.join("pacc.json").exists(), "{}", dir.display()),
        }
        cases += 1;
    }
    assert!(cases > 0);
}

fn compare(path: &Path, got: &[u8]) {
    if std::env::var_os("UPDATE_GOLDEN").is_some() {
        fs::write(path, got).unwrap();
    } else {
        let want = fs::read(path).unwrap();
        assert!(
            got == want,
            "{} differs:\n{}",
            path.display(),
            String::from_utf8_lossy(got)
        );
    }
}
