use super::*;

#[test]
fn expiry_dates_use_the_end_of_the_validity_period() {
    assert_eq!(
        parse_expiry_date("2024", false),
        expiry_at_end_of_day(2024, 12, 31)
    );
    assert_eq!(
        parse_expiry_date("2/24", false),
        expiry_at_end_of_day(2024, 2, 29)
    );
    assert_eq!(
        parse_expiry_date("31/12/69", false),
        expiry_at_end_of_day(2069, 12, 31)
    );
    assert_eq!(
        parse_expiry_date("01/01/70", false),
        expiry_at_end_of_day(1970, 1, 1)
    );
    assert_eq!(
        parse_expiry_date("04/13/2025", false),
        expiry_at_end_of_day(2025, 4, 13)
    );
    assert_eq!(
        parse_expiry_date("05/06/2025", true),
        expiry_at_end_of_day(2025, 6, 5)
    );
    assert_eq!(
        parse_expiry_date("2024-02-29", false),
        expiry_at_end_of_day(2024, 2, 29)
    );
    assert_eq!(
        parse_expiry_date("24. 2. 29.", false),
        expiry_at_end_of_day(2024, 2, 29)
    );
    assert_eq!(parse_expiry_date("2023-02-29", false), None);
    assert_eq!(parse_expiry_date("13/2024", false), None);
    assert_eq!(parse_expiry_date("", false), None);
}

#[test]
fn expiry_dates_end_at_235959_in_the_local_timezone() {
    let expires_at = expiry_at_end_of_day(2024, 3, 31).unwrap();
    let seconds = libc::time_t::try_from(expires_at.div_euclid(1_000)).unwrap();
    // SAFETY: every field of libc::tm admits a zero value.
    let mut local = unsafe { std::mem::zeroed::<libc::tm>() };
    // SAFETY: both pointers are valid and localtime_r initializes the output.
    assert!(!unsafe { libc::localtime_r(&seconds, &mut local) }.is_null());
    assert_eq!(
        (local.tm_year + 1900, local.tm_mon + 1, local.tm_mday),
        (2024, 3, 31)
    );
    assert_eq!((local.tm_hour, local.tm_min, local.tm_sec), (23, 59, 59));
}

#[test]
fn expiry_status_uses_strict_expiry_and_thirty_day_boundaries() {
    assert_eq!(
        expiration_status(999, 1_000),
        Some(ExpirationStatus::Expired)
    );
    assert_eq!(expiration_status(1_000, 1_000), None);
    assert_eq!(
        expiration_status(1_000 + 30 * MILLIS_PER_DAY - 1, 1_000),
        Some(ExpirationStatus::Expiring)
    );
    assert_eq!(expiration_status(1_000 + 30 * MILLIS_PER_DAY, 1_000), None);
}

#[test]
fn expiring_cards_include_all_expiry_fields_but_not_inactive_cards() {
    let xml = br#"<database>
        <card id="expired" title="Expired"><field name="Expiry" type="expiry">12/2023</field></card>
        <card id="upcoming" title="Upcoming"><field name="Expiration date" type="date">03/2024</field></card>
        <card id="multiple" title="Multiple"><field name="Expiry" type="expiry">12/2023</field><field name="Ablaufdatum" type="date">03/2024</field></card>
        <card id="far" title="Far"><field name="Expires" type="expiry">06/2024</field></card>
        <card id="archived" title="Archived" archived="true"><field name="Expiry" type="expiry">03/2024</field></card>
        <card id="deleted" title="Deleted" deleted="true"><field name="Expiry" type="expiry">03/2024</field></card>
        <card id="template" title="Template" template="true"><field name="Expiry" type="expiry">03/2024</field></card>
        <card id="secret" title="Secret"><field name="Expiry" type="expiry" password="true">03/2024</field></card>
        <card id="invalid" title="Invalid"><field name="Expiry" type="expiry">not a date</field></card>
        </database>"#;
    let vault =
        Vault::from_encrypted("unused", &encrypt(xml, PASSWORD, 2).unwrap(), PASSWORD).unwrap();
    let now = expiry_at_end_of_day(2024, 3, 15).unwrap() - MILLIS_PER_DAY + 1_000;
    let cards = vault.expiring_cards_at(now);
    assert_eq!(
        cards
            .iter()
            .map(|card| card.id.as_str())
            .collect::<Vec<_>>(),
        ["expired", "upcoming", "multiple"]
    );
    assert_eq!(
        cards[0].expiration.unwrap().status,
        ExpirationStatus::Expired
    );
    assert_eq!(
        cards[1].expiration.unwrap().status,
        ExpirationStatus::Expiring
    );
    assert_eq!(
        cards[2].expiration.unwrap().status,
        ExpirationStatus::Expiring
    );
}
