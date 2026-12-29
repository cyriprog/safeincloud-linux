#[derive(Clone)]
pub struct Field {
    pub name: String,
    pub kind: String,
    pub password: bool,
    pub value: String,
}
impl Field {
    pub fn effective_kind(&self) -> &str {
        if self.password {
            "password"
        } else {
            &self.kind
        }
    }
}
#[derive(Clone)]
pub struct Card {
    pub id: String,
    pub title: String,
    pub is_passkey: bool,
    pub fields: Vec<Field>,
    pub expiration: Option<Expiration>,
    pub notes: String,
    pub favorite: bool,
    pub archived: bool,
    pub deleted: bool,
    pub label_ids: Vec<String>,
    pub attachments: Vec<super::Attachment>,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Expiration {
    pub expires_at_millis: i64,
    pub status: ExpirationStatus,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ExpirationStatus {
    Expired,
    Expiring,
}
#[derive(Clone)]
pub struct Label {
    pub id: String,
    pub name: String,
}
