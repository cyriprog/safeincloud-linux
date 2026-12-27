use super::expiration::{
    expiration_status, expiry_at_end_of_day, parse_expiry_date, MILLIS_PER_DAY,
};
use super::format::{encrypt_cbc, pack, password_bytes};
use super::*;
use flate2::{write::ZlibEncoder, Compression};
use pbkdf2::pbkdf2_hmac;
use sha1::Sha1;
use std::{fs, io::Write};

const XML: &[u8] = br#"<?before preserve?><database future="yes" xmlns:x="urn:future"><!--keep--><label id="9" name="Home"/><card id="7" title="Old" time_stamp="123" future="x" star="true"><field name="Secret" type="password" unknown="yes" x:unknown="also"><![CDATA[fake]]><extra foo="bar"/></field><notes>old</notes><label_id>9</label_id><image opaque="yes"/></card><unknown a="b"/></database><!--after-->"#;
const PASSWORD: &str = "päss🔒";

fn field(value: &str) -> Field {
    Field {
        name: "Secret".into(),
        kind: "password".into(),
        password: false,
        value: value.into(),
    }
}
fn fixture() -> &'static [u8] {
    include_bytes!("../../../tests/fixtures/upstream-demo.db")
}

mod editing;
mod expiration;
#[cfg(debug_assertions)]
mod export;
mod format;
mod merge;
mod storage;
